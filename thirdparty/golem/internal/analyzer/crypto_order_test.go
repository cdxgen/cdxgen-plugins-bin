package analyzer

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

const cryptoOrderFixture = "../../testdata/cryptoorder"

// TestCryptoStoreOrder holds which assignments a read can see. A value that
// is certainly overwritten is not reported; where the order is not proven,
// every value is. The fixture states the expectation on the line of each use.
func TestCryptoStoreOrder(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.FromSlash(cryptoOrderFixture), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, operation := range report.Crypto.Operations {
		value := operation.Algorithm
		if isCA, ok := operation.Properties["isCA"]; ok && value != "X.509 certificate" {
			value += " isCA=" + isCA
		}
		got[at(operation.Range)] = append(got[at(operation.Range)], value)
	}
	data, err := os.ReadFile(filepath.Join(cryptoOrderFixture, "order.go"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for i, line := range strings.Split(string(data), "\n") {
		code, want, found := strings.Cut(line, ") // ")
		if !found || !strings.Contains(code, "(") {
			continue
		}
		checked++
		key := at(rangeAt("order.go", i+1))
		values := got[key]
		sort.Strings(values)
		expected := strings.FieldsFunc(want, func(r rune) bool { return r == ',' })
		if !strings.Contains(want, "X.509") {
			expected = strings.Fields(want)
		}
		for i := range expected {
			expected[i] = strings.TrimSpace(expected[i])
		}
		sort.Strings(expected)
		if strings.Join(values, ", ") != strings.Join(expected, ", ") {
			t.Errorf("%s %s): got %v, want %v", key, strings.TrimSpace(code), values, expected)
		}
	}
	if checked < 20 {
		t.Fatalf("only %d annotated uses read from the fixture", checked)
	}
	// The uses of main.go a later assignment used to add a weak size to.
	for _, operation := range report.Crypto.Operations {
		if at(operation.Range) == useLine(t, "rsa.GenerateKey(rand.Reader, c.bits)") && operation.Algorithm != "RSA-2048" {
			t.Errorf("overwritten field: %s", operation.Algorithm)
		}
		if at(operation.Range) == useLine(t, "rsa.GenerateKey(rand.Reader, x)") && operation.Algorithm != "RSA-4096" {
			t.Errorf("overwritten variable: %s", operation.Algorithm)
		}
	}
}

func rangeAt(file string, line int) model.Range {
	return model.Range{Start: model.Position{Filename: file, Line: line}}
}

func useLine(t *testing.T, text string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(cryptoOrderFixture, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == text {
			return at(rangeAt("main.go", i+1))
		}
	}
	t.Fatalf("main.go has no line %q", text)
	return ""
}
