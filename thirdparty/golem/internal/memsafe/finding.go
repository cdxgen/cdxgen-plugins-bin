package memsafe

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// Fingerprint computes the finding fingerprint of the shared contract: 16
// lowercase hex characters, the first 16 of the SHA-256 of the rule id, the
// canonical function, the relative file and the sorted, lowercased, deduped
// API names of the flow, joined with commas and separated by NUL. No line
// numbers go in, so a finding survives unrelated edits and a run can be
// baselined against another.
func Fingerprint(ruleID string, function string, file string, flow []model.MemorySafetyFlowStep) string {
	apis := make([]string, 0, len(flow))
	for _, step := range flow {
		apis = append(apis, strings.ToLower(step.Note))
	}
	sort.Strings(apis)
	apis = dedupeStrings(apis)
	basis := ruleID + "\x00" + function + "\x00" + file + "\x00" + strings.Join(apis, ",")
	digest := sha256.Sum256([]byte(basis))
	return hex.EncodeToString(digest[:8])
}

func dedupeStrings(in []string) []string {
	out := in[:0]
	for i, value := range in {
		if i == 0 || value != in[i-1] {
			out = append(out, value)
		}
	}
	return out
}

// SARIFLevel maps a finding severity to the SARIF level the contract defines:
// critical and high to error, medium to warning, the rest to note.
func SARIFLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// confidenceRank orders the confidence vocabulary so a minimum-confidence
// floor can filter findings.
func confidenceRank(confidence string) int {
	switch strings.ToLower(confidence) {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}
