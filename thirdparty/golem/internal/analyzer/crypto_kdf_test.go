package analyzer

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestStandardKeyDerivation holds that the derivation functions and HPKE of
// the standard library are inventoried and are data-flow sinks under both
// engines.
func TestStandardKeyDerivation(t *testing.T) {
	derivations := []string{"crypto/hkdf.Expand", "crypto/hkdf.Extract", "crypto/hkdf.Key", "crypto/hpke.Open", "crypto/pbkdf2.Key"}
	for _, engine := range []string{"seam", "legacy"} {
		report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "kdfflow"), IncludeLocal: true, CallGraphMode: "static", DataFlowMode: "crypto", DataFlowPacks: []string{"all"}, TaintEngine: engine, ToolVersion: "test"})
		if err != nil {
			t.Fatal(err)
		}
		var sinks []string
		for _, slice := range report.DataFlow.Slices {
			symbol, _, _ := strings.Cut(slice.SinkSymbol, "[")
			sinks = append(sinks, symbol)
		}
		sinks = uniqueSorted(sinks)
		if !slices.Equal(sinks, derivations) {
			t.Errorf("%s: flows into %v, want %v", engine, sinks, derivations)
		}
		if engine != "seam" {
			continue
		}
		found := map[string]bool{}
		for _, operation := range report.Crypto.Operations {
			found[operation.Algorithm] = true
		}
		for _, algorithm := range []string{"PBKDF2", "HKDF", "HPKE", "MLKEM768-X25519", "HKDF-SHA256", "HKDF-SHA384", "AES-256-GCM", "ChaCha20-Poly1305", "ECDH-P384"} {
			if !found[algorithm] {
				t.Errorf("no operation of %s", algorithm)
			}
		}
	}
}
