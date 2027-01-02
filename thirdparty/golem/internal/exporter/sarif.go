package exporter

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// SARIFSchema is the schema URL emitted in SARIF output.
const SARIFSchema = "https://json.schemastore.org/sarif-2.1.0.json"

// SARIFOptions configures SARIF rendering.
type SARIFOptions struct {
	// BaseURI is stripped from result locations so they are repository-relative,
	// which is what code-scanning consumers expect.
	BaseURI string
	// ToolName and ToolVersion identify the producing tool.
	ToolName    string
	ToolVersion string
}

// WriteSARIF renders a report's data-flow slices as SARIF 2.1.0 results, one
// result per flow, with the flow path attached as a code-flow so a reviewer can
// step through it.
//
// The results are written one at a time in the order a whole-document
// marshalling would place them (sorted by flow key, then rule id): a report
// with a flow per call site produces a document whose size follows the
// evidence, and building every result map before writing held the whole of it
// in memory. The envelope is written by hand in the key order encoding/json
// sorts map keys into, with each piece rendered through the same encoder
// settings, so the bytes match the document a marshal-all would produce.
func WriteSARIF(w io.Writer, report *model.Report, options SARIFOptions) error {
	if report == nil {
		return fmt.Errorf("nil report")
	}
	toolName := options.ToolName
	if toolName == "" {
		toolName = "golem"
	}

	nodes := map[string]model.DataFlowNode{}
	var slices []model.DataFlowSlice
	if report.DataFlow != nil {
		for _, node := range report.DataFlow.Nodes {
			nodes[node.ID] = node
		}
		slices = report.DataFlow.Slices
	}

	rules := map[string]map[string]any{}
	for _, slice := range slices {
		ruleID := sarifRuleID(slice)
		if _, ok := rules[ruleID]; !ok {
			rules[ruleID] = sarifRule(ruleID, slice)
		}
	}
	ruleList := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, rule)
	}
	sort.Slice(ruleList, func(i, j int) bool {
		return ruleList[i]["id"].(string) < ruleList[j]["id"].(string)
	})
	// The results order a whole-document marshalling would produce.
	order := make([]int, len(slices))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		left, right := slices[order[i]], slices[order[j]]
		if left.FlowKey != right.FlowKey {
			return left.FlowKey < right.FlowKey
		}
		return sarifRuleID(left) < sarifRuleID(right)
	})

	driver := map[string]any{
		"name":           toolName,
		"version":        nonEmptyString(options.ToolVersion, report.Tool.Version),
		"informationUri": "https://github.com/cdxgen/cdxgen-plugins-bin",
		"rules":          ruleList,
	}

	// encodeValue renders v with its internal lines at the given indent,
	// which is what a whole-document marshalling would place under a key
	// printed one indent shallower. HTML escaping stays on: the encoder
	// this replaces never turned it off.
	encodeValue := func(v any, depth int) ([]byte, error) {
		return encodeIndent(v, depth, true, true)
	}
	if _, err := io.WriteString(w, "{\n  \"$schema\": "); err != nil {
		return err
	}
	if err := writeBytes(w, SARIFSchema, encodeValue, 0); err != nil {
		return err
	}
	if _, err := io.WriteString(w, ",\n  \"runs\": [\n    {\n      \"results\": "); err != nil {
		return err
	}
	if len(order) == 0 {
		if _, err := io.WriteString(w, "[]"); err != nil {
			return err
		}
	} else {
		if _, err := io.WriteString(w, "["); err != nil {
			return err
		}
		for position, index := range order {
			if position > 0 {
				if _, err := io.WriteString(w, ","); err != nil {
					return err
				}
			}
			// A result element sits at indent 4: eight spaces before its
			// brace, and its own keys one indent deeper, which is what
			// encodeIndent produces for depth 4.
			result := sarifResult(slices[index], nodes, options)
			b, err := encodeValue(result, 4)
			if err != nil {
				return err
			}
			if _, err := io.WriteString(w, "\n        "); err != nil {
				return err
			}
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "\n      ]"); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, ",\n      \"tool\": "); err != nil {
		return err
	}
	if err := writeBytes(w, map[string]any{"driver": driver}, encodeValue, 3); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "\n    }\n  ],\n  \"version\": "); err != nil {
		return err
	}
	if err := writeBytes(w, "2.1.0", encodeValue, 0); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n}\n")
	return err
}

// writeBytes renders one envelope value and writes it. The depth only
// matters for values that span lines: the driver object's keys sit one indent
// deeper than the `tool` key the envelope prints at indent 3.
func writeBytes(w io.Writer, v any, encodeValue func(any, int) ([]byte, error), depth int) error {
	b, err := encodeValue(v, depth)
	if err != nil {
		return err
	}
	_, werr := w.Write(b)
	return werr
}

func sarifRuleID(slice model.DataFlowSlice) string {
	if slice.RuleID == "" {
		return "GOLEM-DATAFLOW-GENERIC"
	}
	return slice.RuleID
}

func sarifRule(ruleID string, slice model.DataFlowSlice) map[string]any {
	return map[string]any{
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

func sarifResult(slice model.DataFlowSlice, nodes map[string]model.DataFlowNode, options SARIFOptions) map[string]any {
	sinkNode := nodes[slice.SinkID]
	result := map[string]any{
		"ruleId": sarifRuleID(slice),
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
	return result
}

func sarifMessage(slice model.DataFlowSlice) string {
	source := nonEmptyString(slice.SourceSymbol, slice.SourceName)
	sink := nonEmptyString(slice.SinkSymbol, slice.SinkName)
	message := fmt.Sprintf("%s flows from %s to %s", nonEmptyString(slice.SourceCategory, "tainted value"), source, sink)
	if len(slice.SanitizerNodeIDs) > 0 {
		message += fmt.Sprintf(" (passes %d sanitizer node(s))", len(slice.SanitizerNodeIDs))
	}
	return message
}

func sarifCodeFlow(slice model.DataFlowSlice, nodes map[string]model.DataFlowNode, baseURI string) map[string]any {
	locations := make([]map[string]any, 0, len(slice.NodeIDs))
	for _, id := range slice.NodeIDs {
		node, ok := nodes[id]
		if !ok {
			continue
		}
		locations = append(locations, map[string]any{
			"location": mergeMaps(sarifLocation(node.Position, baseURI), map[string]any{
				"message": map[string]any{"text": fmt.Sprintf("%s: %s", node.Kind, nonEmptyString(node.Symbol, node.Name))},
			}),
		})
	}
	if len(locations) == 0 {
		return nil
	}
	return map[string]any{"threadFlows": []map[string]any{{"locations": locations}}}
}

func sarifLocation(position model.Position, baseURI string) map[string]any {
	uri := filepath.ToSlash(position.Filename)
	if baseURI != "" {
		if rel, err := filepath.Rel(baseURI, position.Filename); err == nil && !strings.HasPrefix(rel, "..") {
			uri = filepath.ToSlash(rel)
		}
	}
	if filepath.VolumeName(uri) != "" {
		// A URI reference that starts with C: names a scheme, not a drive.
		uri = fileURI(uri)
	}
	region := map[string]any{"startLine": maxInt(position.Line, 1)}
	if position.Column > 0 {
		region["startColumn"] = position.Column
	}
	return map[string]any{
		"physicalLocation": map[string]any{
			"artifactLocation": map[string]any{"uri": uri},
			"region":           region,
		},
	}
}

// fileURI names an absolute path as a file URI. A Windows path gains the slash
// that separates the drive letter from the empty host name, and a UNC path
// already starts with its host name.
func fileURI(path string) string {
	path = filepath.ToSlash(path)
	switch {
	case strings.HasPrefix(path, "//") && filepath.VolumeName(path) != "":
		return "file:" + path
	case strings.HasPrefix(path, "/"):
		return "file://" + path
	default:
		return "file:///" + path
	}
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low", "info", "informational":
		return "note"
	default:
		return "warning"
	}
}

func securitySeverity(riskScore int, severity string) float64 {
	if riskScore > 0 {
		return float64(riskScore) / 10
	}
	switch strings.ToLower(severity) {
	case "critical":
		return 9.5
	case "high":
		return 8
	case "medium":
		return 5.5
	case "low":
		return 3
	default:
		return 5
	}
}

func mergeMaps(base, extra map[string]any) map[string]any {
	for key, value := range extra {
		base[key] = value
	}
	return base
}

func nonEmptyString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
