package analyzer

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestOverwrittenTLSSettings holds that a tls.Config value overwritten before
// anything can read it is not reported, and that every other one is.
func TestOverwrittenTLSSettings(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "tlsorder")
	file, err := os.Open(filepath.Join(dir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	want := map[int]string{}
	annotation := regexp.MustCompile(`// want: (.*)$`)
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		if found := annotation.FindStringSubmatch(scanner.Text()); found != nil {
			want[line] = found[1]
		}
	}
	report, err := Analyze(Options{Dir: dir, IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, protocol := range report.Crypto.Protocols {
		if protocol.Symbol != "crypto/tls.Config" || protocol.Name != "TLS" {
			continue
		}
		var properties []string
		for key, value := range protocol.Properties {
			if !strings.HasSuffix(key, "Source") {
				properties = append(properties, key+"="+value)
			}
		}
		// A mention of the type is a protocol too, with nothing set.
		if len(properties) == 0 {
			continue
		}
		slices.Sort(properties)
		got[protocol.Range.Start.Line] = strings.Join(properties, " ")
	}
	for line, properties := range want {
		if got[line] != properties {
			t.Errorf("line %d: reported %q, want %q", line, got[line], properties)
		}
	}
	for line, properties := range got {
		if want[line] == "" {
			t.Errorf("line %d: reported %q, want nothing", line, properties)
		}
	}
	// A dropped value raises no finding about it either.
	for _, finding := range report.Crypto.Findings {
		if finding.RuleID == "GOLEM-CRYPTO-TLS-LEGACY-VERSION" && want[finding.Range.Start.Line] == "" {
			t.Errorf("line %d: a finding for a value that is never read", finding.Range.Start.Line)
		}
	}
}
