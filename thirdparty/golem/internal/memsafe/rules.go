// Package memsafe implements golem's half of the shared rusi/golem/kosi
// memory-safety contract: the rule registry, the finding fingerprint, the
// SARIF rendering, and the fact passes that turn unsafe, cgo, syscall and
// reflect usage into findings.
//
// The rule registry and the finding shape live in
// scripts/memsafe/ of the plugins repository; rules.json is the embedded copy
// of that file, and rules_test.go holds the copy in step with it. A finding
// follows scripts/memsafe/finding.schema.json, and the SARIF document equals
// scripts/memsafe/golden-sarif.json once the tool identity is normalised.
package memsafe

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

//go:embed rules.json
var rulesJSON []byte

// Rule is one registry entry.
type Rule struct {
	ID              string            `json:"id"`
	Tool            string            `json:"tool"`
	Class           string            `json:"class"`
	CWEs            []int             `json:"cwes"`
	Kind            string            `json:"kind"`
	Severity        string            `json:"severity"`
	Confidence      string            `json:"confidence"`
	Capabilities    []string          `json:"capabilities"`
	ConfidenceByCWE map[string]string `json:"confidenceByCwe,omitempty"`
	Message         string            `json:"message"`
}

// Registry is the rule registry document.
type Registry struct {
	Version int      `json:"version"`
	Comment []string `json:"comment"`
	Rules   []Rule   `json:"rules"`
}

// BuiltinRegistry parses the embedded copy of the shared registry. The file
// is held in step with scripts/memsafe/rules.json by rules_test.go.
func BuiltinRegistry() (*Registry, error) {
	var registry Registry
	if err := json.Unmarshal(rulesJSON, &registry); err != nil {
		return nil, fmt.Errorf("the embedded rule registry must parse: %w", err)
	}
	return &registry, nil
}

// Rule returns the entry for id, or nil when the registry does not know it.
func (r *Registry) Rule(id string) *Rule {
	for i := range r.Rules {
		if r.Rules[i].ID == id {
			return &r.Rules[i]
		}
	}
	return nil
}

// GolemRule returns the entry for id only when golem owns it. Corpus
// annotations validate against this, so a negative expectation can never be
// satisfied vacuously by a rule another analyzer emits.
func (r *Registry) GolemRule(id string) *Rule {
	rule := r.Rule(id)
	if rule == nil || rule.Tool != "golem" {
		return nil
	}
	return rule
}

// ConfidenceFor returns the confidence a finding of rule on cwe carries by
// default: the per-CWE override when the registry names one, else the rule's
// own.
func (r *Registry) ConfidenceFor(rule *Rule, cwe int) string {
	if override, ok := rule.ConfidenceByCWE[fmt.Sprint(cwe)]; ok {
		return override
	}
	return rule.Confidence
}

// BuildFinding fills one finding's metadata from its rule: kind, severity,
// the message template with {api} and {function} replaced, and the
// fingerprint. The caller supplies the confidence, because evidence may raise
// or lower it, and picks the CWE the finding reports from the rule's list.
func (r *Registry) BuildFinding(ruleID string, cwe int, confidence string, api string, function string, file string, line int, column int, flow []model.MemorySafetyFlowStep, purl string) (*model.MemorySafetyFinding, error) {
	rule := r.Rule(ruleID)
	if rule == nil {
		return nil, fmt.Errorf("unknown rule %q", ruleID)
	}
	if !ruleReportsCWE(rule, cwe) {
		return nil, fmt.Errorf("rule %s does not report CWE-%d", ruleID, cwe)
	}
	message := strings.ReplaceAll(rule.Message, "{api}", api)
	message = strings.ReplaceAll(message, "{function}", function)
	return &model.MemorySafetyFinding{
		RuleID:      rule.ID,
		CWE:         cwe,
		Kind:        rule.Kind,
		Severity:    rule.Severity,
		Confidence:  confidence,
		Message:     message,
		File:        file,
		Line:        line,
		Column:      column,
		Function:    function,
		PURL:        purl,
		Flow:        flow,
		Fingerprint: Fingerprint(ruleID, function, file, flow),
	}, nil
}

func ruleReportsCWE(rule *Rule, cwe int) bool {
	for _, listed := range rule.CWEs {
		if listed == cwe {
			return true
		}
	}
	return false
}

// knownGolemRegistry caches the parsed registry for the lookups the corpus
// grammar makes on every annotation it parses.
var (
	knownGolemOnce  sync.Once
	knownGolemErr   error
	knownGolemRules *Registry
)

// KnownGolemRule returns golem's registry entry for id, or nil when the id is
// unknown or belongs to another analyzer.
func KnownGolemRule(id string) *Rule {
	knownGolemOnce.Do(func() {
		knownGolemRules, knownGolemErr = BuiltinRegistry()
	})
	if knownGolemErr != nil {
		return nil
	}
	return knownGolemRules.GolemRule(id)
}
