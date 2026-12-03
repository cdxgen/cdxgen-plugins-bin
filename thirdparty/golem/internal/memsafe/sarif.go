package memsafe

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// SARIFSchema is the schema URL the findings SARIF document states, the same
// one the shared golden file carries.
const SARIFSchema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

// SARIFOptions carries the tool identity and the analysed root a SARIF
// document states. MinConfidence, when set to high, medium or low, drops
// findings below that confidence from the document.
type SARIFOptions struct {
	ToolName           string
	ToolVersion        string
	ToolInformationURI string
	SourceRootURI      string
	MinConfidence      string
}

// RenderSARIF renders findings as the SARIF 2.1.0 document the shared
// contract pins: one run, only the rules that fired in tool.driver.rules in
// id order, one result per finding with its flow as a code flow and its
// fingerprint in partialFingerprints, results sorted by file, line, column
// and rule id so a document is deterministic.
func RenderSARIF(findings []model.MemorySafetyFinding, registry *Registry, options SARIFOptions) map[string]any {
	floor := 0
	if options.MinConfidence != "" {
		floor = confidenceRank(options.MinConfidence)
	}
	shown := make([]model.MemorySafetyFinding, 0, len(findings))
	for _, finding := range findings {
		if confidenceRank(finding.Confidence) >= floor {
			shown = append(shown, finding)
		}
	}

	firedIDs := map[string]bool{}
	for _, finding := range shown {
		firedIDs[finding.RuleID] = true
	}
	ids := make([]string, 0, len(firedIDs))
	for id := range firedIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		rules = append(rules, sarifRule(id, registry))
	}

	// Results sort by file, then line, then column, then rule id, then
	// fingerprint, so the same findings always render the same document.
	sorted := append([]model.MemorySafetyFinding{}, shown...)
	sort.SliceStable(sorted, func(i, j int) bool {
		left, right := sorted[i], sorted[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Column != right.Column {
			return left.Column < right.Column
		}
		if left.RuleID != right.RuleID {
			return left.RuleID < right.RuleID
		}
		return left.Fingerprint < right.Fingerprint
	})
	results := make([]map[string]any, 0, len(sorted))
	for i := range sorted {
		results = append(results, sarifResult(&sorted[i], ids, options))
	}

	toolName := options.ToolName
	if toolName == "" {
		toolName = "golem"
	}
	informationURI := options.ToolInformationURI
	if informationURI == "" {
		informationURI = "https://github.com/cdxgen/cdxgen-plugins-bin"
	}
	sourceRoot := options.SourceRootURI
	if sourceRoot == "" {
		sourceRoot = "file:///"
	}
	return map[string]any{
		"$schema": SARIFSchema,
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name":           toolName,
				"version":        options.ToolVersion,
				"informationUri": informationURI,
				"rules":          rules,
			}},
			"originalUriBaseIds": map[string]any{
				"%SRCROOT%": map[string]any{"uri": sourceRoot},
			},
			"results": results,
		}},
	}
}

// sarifRule renders one fired rule. The primary CWE is the rule's first, which
// is what the shared layout pins into shortDescription, helpUri and tags.
func sarifRule(id string, registry *Registry) map[string]any {
	rule := registry.Rule(id)
	if rule == nil {
		return map[string]any{"id": id}
	}
	primary := 0
	if len(rule.CWEs) > 0 {
		primary = rule.CWEs[0]
	}
	return map[string]any{
		"id":                   rule.ID,
		"name":                 rule.Kind,
		"shortDescription":     map[string]any{"text": fmt.Sprintf("CWE-%d %s", primary, rule.Kind)},
		"helpUri":              fmt.Sprintf("https://cwe.mitre.org/data/definitions/%d.html", primary),
		"defaultConfiguration": map[string]any{"level": SARIFLevel(rule.Severity)},
		"properties": map[string]any{
			"tags":       []string{"memory-safety", fmt.Sprintf("CWE-%d", primary), rule.Kind},
			"confidence": rule.Confidence,
		},
	}
}

func sarifResult(finding *model.MemorySafetyFinding, firedIDs []string, options SARIFOptions) map[string]any {
	steps := make([]map[string]any, 0, len(finding.Flow))
	for _, step := range finding.Flow {
		steps = append(steps, map[string]any{
			"location": map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{
						"uri":       step.File,
						"uriBaseId": "%SRCROOT%",
					},
					"region": map[string]any{
						"startLine":   step.Line,
						"startColumn": step.Column,
					},
				},
				"message": map[string]any{"text": fmt.Sprintf("%s: %s", step.Role, step.Note)},
			},
		})
	}
	result := map[string]any{
		"ruleId":    finding.RuleID,
		"ruleIndex": indexOf(firedIDs, finding.RuleID),
		"level":     SARIFLevel(finding.Severity),
		"message":   map[string]any{"text": finding.Message},
		"locations": []map[string]any{{
			"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{
					"uri":       finding.File,
					"uriBaseId": "%SRCROOT%",
				},
				"region": map[string]any{
					"startLine":   finding.Line,
					"startColumn": finding.Column,
				},
			},
		}},
		"partialFingerprints": map[string]any{
			"memorySafetyFinding/v1": finding.Fingerprint,
		},
		"codeFlows": []map[string]any{{
			"threadFlows": []map[string]any{{"locations": steps}},
		}},
	}
	if len(finding.UsageScopes) > 0 {
		result["properties"] = map[string]any{
			"usageScopes": strings.Join(finding.UsageScopes, ","),
		}
	}
	return result
}

func indexOf(values []string, want string) int {
	for i, value := range values {
		if value == want {
			return i
		}
	}
	return 0
}
