package analyzer

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestPostQuantumStandardAPI calls every crypto/hpke and crypto/mldsa entry of
// the catalog and holds what is reported at each call.
func TestPostQuantumStandardAPI(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "pqcapi")
	source, err := os.Open(filepath.Join(dir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	want, none := map[int]string{}, map[int]bool{}
	scanner := bufio.NewScanner(source)
	for line := 1; scanner.Scan(); line++ {
		if _, found, ok := strings.Cut(scanner.Text(), "// want: "); ok {
			want[line] = found
		}
		none[line] = strings.HasSuffix(scanner.Text(), "// none")
	}
	report, err := Analyze(Options{Dir: dir, IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int][]string{}
	called := map[string]bool{}
	for _, operation := range report.Crypto.Operations {
		got[operation.Range.Start.Line] = append(got[operation.Range.Start.Line], operation.Algorithm)
		called[operation.Symbol] = true
	}
	for line, algorithm := range want {
		if !slices.Contains(got[line], algorithm) {
			t.Errorf("line %d: reported %v, want %s", line, got[line], algorithm)
		}
	}
	for line, algorithms := range got {
		if none[line] {
			t.Errorf("line %d: reported %v, want nothing", line, algorithms)
		}
	}
	for symbol, class := range cryptoSymbolCatalog {
		standard := strings.HasPrefix(symbol, "crypto/hpke.") || strings.HasPrefix(symbol, "crypto/mldsa.")
		// A key that is only parsed is material and no operation of its own.
		if standard && class.assetType == "algorithm" && !called[symbol] {
			t.Errorf("%s is in the catalog and testdata/pqcapi never reaches it", symbol)
		}
	}
}
