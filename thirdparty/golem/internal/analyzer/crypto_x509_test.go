package analyzer

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

const x509UsesFixture = "../../testdata/x509uses"

func x509UsesReport(t *testing.T) *model.Report {
	t.Helper()
	report, err := Analyze(Options{Dir: filepath.FromSlash(x509UsesFixture), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	return report
}

// TestX509Uses holds the operation and the material of every line of the
// fixture. A line states them after "//=" as operation, algorithm, the
// materials of the line and, where the call proves one, the algorithm
// constant, with " / " between two operations. A line without a
// statement must give no record at all.
func TestX509Uses(t *testing.T) {
	report := x509UsesReport(t)
	assets := map[string]model.CryptoAsset{}
	for _, asset := range report.Crypto.Assets {
		if asset.AssetType == "certificate" {
			assets[asset.ID] = asset
		}
	}
	materials := map[string][]string{}
	for _, material := range report.Crypto.Materials {
		key := at(material.Range)
		materials[key] = append(materials[key], material.Type)
	}
	got := map[string][]string{}
	for _, operation := range report.Crypto.Operations {
		key := at(operation.Range)
		material := "-"
		if types := materials[key]; len(types) > 0 {
			slices.Sort(types)
			material = strings.Join(types, "+")
		}
		text := operation.OperationType + ", " + operation.Algorithm + ", " + material
		for _, property := range []string{"signatureAlgorithm", "cipher"} {
			if value := operation.Properties[property]; value != "" {
				text += ", " + strings.ReplaceAll(value, ",", "+")
			}
		}
		got[key] = append(got[key], text)
		if _, isCertificate := assets[operation.AssetID]; isCertificate != (operation.Algorithm == "X.509 certificate") {
			t.Errorf("%s: %s has the certificate asset %q", key, text, operation.AssetID)
		}
	}
	for key, types := range materials {
		if len(got[key]) == 0 {
			t.Errorf("%s: material %v without an operation", key, types)
		}
	}
	checked := 0
	for _, file := range []string{"main.go", "uses.go", "dot.go"} {
		data, err := os.ReadFile(filepath.Join(x509UsesFixture, file))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			var want []string
			if _, text, ok := strings.Cut(line, "//= "); ok {
				want = strings.Split(text, " / ")
				checked += len(want)
			}
			if key := at(rangeAt(file, i+1)); !slices.Equal(uniqueSorted(got[key]), uniqueSorted(want)) {
				t.Errorf("%s %s\n\tgot  %q\n\twant %q", key, strings.TrimSpace(line), got[key], want)
			}
		}
	}
	if checked != len(report.Crypto.Operations) {
		t.Errorf("%d operations annotated, %d reported", checked, len(report.Crypto.Operations))
	}
}

// TestX509AssetSymbols holds the certificate assets: one for each function
// that works on a certificate, named by the first call that does.
func TestX509AssetSymbols(t *testing.T) {
	want := []string{
		"certificateMethods CheckSignature",
		"dotImport ParseCertificate",
		"embedded Verify",
		"issue CreateCertificate",
		"parse ParseCertificate",
		"parseAll ParseCertificates",
		"pools AppendCertsFromPEM",
		"requests CreateCertificateRequest",
		"revocation CheckSignatureFrom",
		"revocationKeys CreateRevocationList",
		"verify Verify",
	}
	report := x509UsesReport(t)
	var got []string
	for _, asset := range report.Crypto.Assets {
		if asset.AssetType != "certificate" {
			continue
		}
		got = append(got, strings.TrimPrefix(asset.Function, "example.com/x509uses.")+" "+strings.TrimPrefix(asset.Symbol, "crypto/x509."))
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	var libraries []string
	for _, library := range report.Crypto.Libraries {
		if library.Path == "crypto/x509" {
			libraries = append(libraries, filepath.Base(library.Range.Start.Filename)+" "+library.Family)
		}
	}
	slices.Sort(libraries)
	if want := []string{"dot.go certificate", "main.go certificate", "uses.go certificate"}; !slices.Equal(libraries, want) {
		t.Errorf("libraries %q, want %q", libraries, want)
	}
}
