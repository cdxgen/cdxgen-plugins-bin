package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSyntaxShapeReaders covers readers that depend on how code is written:
// Go 1.27 promoted keys in literals, promoted fields set after construction,
// elided composite literal types and explicitly instantiated calls.
func TestSyntaxShapeReaders(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/shape\n\ngo 1.27\n",
		"main.go": `package main

import (
	"crypto/tls"
	"crypto/x509"
	"reflect"
	"slices"
)

type Wrapper struct{ tls.Config }

func main() {
	a := &Wrapper{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS10}
	b := &Wrapper{}
	b.RootCAs = x509.NewCertPool()
	h := []reflect.StringHeader{{}}
	_ = slices.Index[[]int]([]int{1}, 1)
	_, _, _ = a, b, h
}
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Analyze(Options{Dir: dir, IncludeLocal: true, IncludeStdlib: true, CallGraphMode: "none", MemorySafety: true, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	counts := map[string]int{}
	for _, finding := range report.Crypto.Findings {
		counts[finding.RuleID]++
	}
	for rule, want := range map[string]int{"GOLEM-CRYPTO-TLS-CUSTOM-ROOTS": 2, "GOLEM-CRYPTO-TLS-LEGACY-VERSION": 1} {
		if counts[rule] != want {
			t.Errorf("%s: got %d findings, want %d (%v)", rule, counts[rule], want, counts)
		}
	}
	calls := 0
	for _, usage := range report.Usages {
		if usage.Name == "Index" && usage.Call {
			calls++
		}
	}
	if calls != 1 {
		t.Errorf("explicitly instantiated call: got %d call usages, want 1", calls)
	}
	headers := 0
	for _, finding := range report.MemorySafetyFindings {
		if finding.RuleID == "GOLEM-MS-HDR-001" {
			headers++
		}
	}
	if headers != 1 {
		t.Errorf("elided reflect header literal: got %d findings, want 1", headers)
	}
}
