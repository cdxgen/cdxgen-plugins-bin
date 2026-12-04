package model

import "strconv"

// The memory-safety finding model of the shared rusi/golem/kosi contract. One
// finding carries a rule id, one CWE, a kind, severity and confidence, a
// message that names the API and the function, the site, an evidence flow, and
// a fingerprint that survives unrelated edits. The JSON keys are the camelCase
// keys of scripts/memsafe/finding.schema.json, and every field of the schema
// is required except purl, which is absent for a finding in the analysed
// project's own code.

// MemorySafetyFlowStep is one step of a finding's evidence flow.
type MemorySafetyFlowStep struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	// Role names what the step contributed: alloc, free, escape,
	// use-after-free, convert, convert-back, offset, length, header, alias,
	// write, go-pointer, mmap, munmap, finalizer, raw-pointer,
	// pointer-arithmetic.
	Role string `json:"role"`
	// Note names the API or fact the step names. Never source text.
	Note string `json:"note"`
}

// MemorySafetyFinding is one memory-safety finding in the shared contract
// shape. Fingerprint is the first 16 hex characters of the SHA-256 of the rule
// id, the canonical function, the relative file and the sorted lowercased API
// names of the flow, without line numbers.
type MemorySafetyFinding struct {
	RuleID      string                 `json:"ruleId"`
	CWE         int                    `json:"cwe"`
	Kind        string                 `json:"kind"`
	Severity    string                 `json:"severity"`
	Confidence  string                 `json:"confidence"`
	Message     string                 `json:"message"`
	File        string                 `json:"file"`
	Line        int                    `json:"line"`
	Column      int                    `json:"column"`
	Function    string                 `json:"function"`
	PURL        string                 `json:"purl,omitempty"`
	Flow        []MemorySafetyFlowStep `json:"flow"`
	Fingerprint string                 `json:"fingerprint"`
	// UsageScopes records the runtime/test role of the finding's file for the
	// SARIF result properties. The finding schema forbids additional
	// properties, so the field is not part of the JSON a findings file
	// carries.
	UsageScopes []string `json:"-"`
}

// DedupKey is the stable identity two findings collapse on: the rule and the
// site.
func (f MemorySafetyFinding) DedupKey() string {
	return f.RuleID + "#" + f.File + ":" + strconv.Itoa(f.Line) + ":" + strconv.Itoa(f.Column) + ":" + strconv.Itoa(f.CWE) + ":" + f.Fingerprint
}
