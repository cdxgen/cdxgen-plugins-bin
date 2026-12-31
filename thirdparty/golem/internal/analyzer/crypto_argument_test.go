package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

const cryptoArgumentFixture = "../../testdata/cryptoargument"

// wantedArguments reads the expectation that ends a line of the fixture.
func wantedArguments(t *testing.T) map[int]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(cryptoArgumentFixture, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[int]string{}
	for i, line := range strings.Split(string(data), "\n") {
		if _, want, ok := strings.Cut(line, "//= "); ok {
			wanted[i+1] = strings.TrimSpace(want)
		}
	}
	return wanted
}

// TestCryptoArgument holds the algorithmArgumentKind and Key of the records on
// every annotated line of the fixture.
func TestCryptoArgument(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.FromSlash(cryptoArgumentFixture), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	wanted := wantedArguments(t)
	got := map[int]map[string]bool{}
	add := func(r model.Range, argument model.AlgorithmArgument) {
		text := strings.TrimSpace(argument.AlgorithmArgumentKind + " " + argument.AlgorithmArgumentKey)
		if text == "" {
			text = "-"
		}
		line := r.Start.Line
		if got[line] == nil {
			got[line] = map[string]bool{}
		}
		got[line][text] = true
	}
	for _, operation := range report.Crypto.Operations {
		// The certificate being issued and a use of TLS name no algorithm of
		// their own.
		if operation.OperationType == "use" || operation.Algorithm == "TLS" {
			continue
		}
		add(operation.Range, operation.AlgorithmArgument)
	}
	for _, protocol := range report.Crypto.Protocols {
		if protocol.Symbol == "crypto/tls.Config" && protocol.Properties != nil {
			add(protocol.Range, protocol.AlgorithmArgument)
		}
	}
	for line, want := range wanted {
		var values []string
		for value := range got[line] {
			values = append(values, value)
		}
		sort.Strings(values)
		if strings.Join(values, "; ") != want {
			t.Errorf("main.go:%d: got %q, want %q", line, strings.Join(values, "; "), want)
		}
	}
	for line, values := range got {
		if _, ok := wanted[line]; !ok && !(len(values) == 1 && values["-"]) {
			t.Errorf("main.go:%d has records the fixture does not expect: %v", line, fmt.Sprint(values))
		}
	}

	// Every record of one use agrees with its operation, and nothing else
	// carries the fields.
	byID := map[string]model.AlgorithmArgument{}
	for _, operation := range report.Crypto.Operations {
		byID[operation.ID] = operation.AlgorithmArgument
	}
	for _, finding := range report.Crypto.Findings {
		if want, ok := byID[finding.OperationID]; ok && finding.AlgorithmArgument != want {
			t.Errorf("finding %s at %s carries %+v, its operation %+v", finding.RuleID, at(finding.Range), finding.AlgorithmArgument, want)
		}
	}
	for _, asset := range report.Crypto.Assets {
		if asset.AssetType != "algorithm" && asset.AlgorithmArgumentKind != "" {
			t.Errorf("%s asset %s carries %+v", asset.AssetType, asset.Name, asset.AlgorithmArgument)
		}
		if asset.Name == "sha-256" && asset.AlgorithmArgumentKind != argLiteral {
			t.Errorf("asset sha-256 carries %+v", asset.AlgorithmArgument)
		}
	}
	materials := 0
	for _, material := range report.Crypto.Materials {
		if material.AlgorithmArgumentKind == argConfiguration && material.AlgorithmArgumentKey == "RSA_BITS" {
			materials++
		}
	}
	if materials != 1 {
		t.Errorf("got %d key materials chosen by RSA_BITS, want 1", materials)
	}
}
