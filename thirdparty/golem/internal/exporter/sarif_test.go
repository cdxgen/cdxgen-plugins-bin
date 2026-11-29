package exporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// referenceSARIF rebuilds the document the way a whole-document marshalling
// would produce it: every rule and result as a map, results sorted by flow
// key and rule id, everything handed to one Encoder. WriteSARIF streams the
// same bytes, and this is the check that it still does.
func referenceSARIF(t *testing.T, report *model.Report, options SARIFOptions) []byte {
	t.Helper()
	nodes := map[string]model.DataFlowNode{}
	var slices []model.DataFlowSlice
	if report.DataFlow != nil {
		for _, node := range report.DataFlow.Nodes {
			nodes[node.ID] = node
		}
		slices = report.DataFlow.Slices
	}
	rules := map[string]map[string]any{}
	results := make([]map[string]any, 0, len(slices))
	for _, slice := range slices {
		ruleID := slice.RuleID
		if ruleID == "" {
			ruleID = "GOLEM-DATAFLOW-GENERIC"
		}
		if _, ok := rules[ruleID]; !ok {
			rules[ruleID] = map[string]any{
				"id":                   ruleID,
				"name":                 nonEmptyString(slice.RuleName, ruleID),
				"shortDescription":     map[string]any{"text": nonEmptyString(slice.RuleName, ruleID)},
				"defaultConfiguration": map[string]any{"level": sarifLevel(slice.Severity)},
				"properties": map[string]any{
					"security-severity": fmt.Sprintf("%.1f", securitySeverity(slice.RiskScore, slice.Severity)),
					"tags":              []string{"security", "taint", nonEmptyString(slice.SinkCategory, "flow")},
				},
			}
		}
		sinkNode := nodes[slice.SinkID]
		result := map[string]any{
			"ruleId": ruleID,
			"level":  sarifLevel(slice.Severity),
			"message": map[string]any{
				"text": sarifMessage(slice),
			},
			"locations": []map[string]any{sarifLocation(sinkNode.Position, options.BaseURI)},
			"partialFingerprints": map[string]any{
				"golemFlowKey": slice.FlowKey,
			},
			"properties": map[string]any{
				"sourceCategory": slice.SourceCategory,
				"sinkCategory":   slice.SinkCategory,
				"taintKinds":     slice.TaintKinds,
				"confidence":     slice.Confidence,
				"pathLength":     slice.PathLength,
				"riskScore":      slice.RiskScore,
				"purls":          slice.PURLs,
			},
		}
		if flow := sarifCodeFlow(slice, nodes, options.BaseURI); flow != nil {
			result["codeFlows"] = []map[string]any{flow}
		}
		results = append(results, result)
	}
	ruleList := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, rule)
	}
	sort.Slice(ruleList, func(i, j int) bool {
		return ruleList[i]["id"].(string) < ruleList[j]["id"].(string)
	})
	sort.Slice(results, func(i, j int) bool {
		left := results[i]["partialFingerprints"].(map[string]any)["golemFlowKey"].(string)
		right := results[j]["partialFingerprints"].(map[string]any)["golemFlowKey"].(string)
		if left != right {
			return left < right
		}
		return results[i]["ruleId"].(string) < results[j]["ruleId"].(string)
	})
	document := map[string]any{
		"$schema": SARIFSchema,
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name":           nonEmptyString(options.ToolName, "golem"),
				"version":        nonEmptyString(options.ToolVersion, report.Tool.Version),
				"informationUri": "https://github.com/cdxgen/cdxgen-plugins-bin",
				"rules":          ruleList,
			}},
			"results": results,
		}},
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(document); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWriteSARIFMatchesWholeDocumentEncoding(t *testing.T) {
	options := SARIFOptions{BaseURI: "/repo", ToolName: "golem", ToolVersion: "1"}
	small := &model.Report{
		Tool: model.ToolInfo{Version: "1"},
		DataFlow: &model.DataFlowEvidence{
			Mode:   "security",
			Nodes:  []model.DataFlowNode{{ID: "n1", Kind: "source", Name: "r", Position: model.Position{Filename: "/repo/main.go", Line: 3, Column: 5}}},
			Slices: []model.DataFlowSlice{{ID: "s1", RuleID: "GOLEM-DATAFLOW-TEST", RuleName: "test rule", FlowKey: "k2", SinkID: "n1", Severity: "high", SourceCategory: "env", SinkCategory: "process-exec"}},
		},
	}
	// Two slices sharing a rule, with one empty FlowKey, exercises the rule
	// merge and both levels of the result sort.
	two := &model.Report{
		Tool: model.ToolInfo{Version: "1"},
		DataFlow: &model.DataFlowEvidence{
			Mode: "security",
			Nodes: []model.DataFlowNode{
				{ID: "n1", Kind: "source", Name: "r", Position: model.Position{Filename: "/repo/a.go", Line: 3}},
				{ID: "n2", Kind: "sink", Name: "w", Position: model.Position{Filename: "/repo/a.go", Line: 9}},
			},
			Slices: []model.DataFlowSlice{
				{ID: "s2", RuleID: "GOLEM-DATAFLOW-TEST", FlowKey: "b", SinkID: "n2", Severity: "medium", NodeIDs: []string{"n1", "n2"}},
				{ID: "s1", FlowKey: "a", SinkID: "n1", Severity: "low"},
			},
		},
	}
	// Names and messages carrying <, > and &, a sanitizer, a column, a path
	// outside the base URI and a flow node missing from the node list cover
	// the HTML escaping SARIF keeps on and every branch of the result map.
	markup := &model.Report{
		Tool: model.ToolInfo{Version: "2<&>"},
		DataFlow: &model.DataFlowEvidence{
			Mode: "security",
			Nodes: []model.DataFlowNode{
				{ID: "n1", Kind: "source", Symbol: "os.Getenv<&>", Position: model.Position{Filename: "/repo/a.go", Line: 3, Column: 7}},
				{ID: "n2", Kind: "sink", Name: "exec<cmd>", Position: model.Position{Filename: "/elsewhere/b.go", Line: 9}},
			},
			Slices: []model.DataFlowSlice{{
				ID:               "s1",
				RuleID:           "GOLEM-DATAFLOW-<&>",
				RuleName:         "env <to> exec & more",
				FlowKey:          "k<1>",
				SinkID:           "n2",
				Severity:         "critical",
				RiskScore:        87,
				SourceCategory:   "env<&>",
				SinkCategory:     "process<exec>",
				SourceSymbol:     "os.Getenv",
				SinkName:         "exec.Command",
				TaintKinds:       []string{"env<&>"},
				Confidence:       "high",
				PathLength:       2,
				PURLs:            []string{"pkg:golang/example.com/a&b"},
				NodeIDs:          []string{"n1", "missing", "n2"},
				SanitizerNodeIDs: []string{"n1"},
			}},
		},
	}
	empty := &model.Report{Tool: model.ToolInfo{Version: "1"}}
	reports := map[string]*model.Report{
		"small":  small,
		"two":    two,
		"markup": markup,
		"full":   fullyPopulatedReport(),
		"empty":  empty,
	}
	for name, report := range reports {
		for _, opts := range []SARIFOptions{options, {}} {
			var streamed bytes.Buffer
			if err := WriteSARIF(&streamed, report, opts); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if want := referenceSARIF(t, report, opts); !bytes.Equal(streamed.Bytes(), want) {
				t.Fatalf("%s (options %+v): streamed SARIF differs from whole-document encoding:\nstreamed:\n%s\nwhole:\n%s", name, opts, streamed.String(), want)
			}
		}
	}
}
