package analyzer

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// TestAnalyzeTLSConfigSites covers the crypto/tls.Config fields one
// configuration site sets, from a literal and from assignments, in
// testdata/tlsconfig. The legacy-version finding fires per field whose
// version is below TLS 1.2, and a same-named field on another type stays
// unread.
func TestAnalyzeTLSConfigSites(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "tlsconfig"), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	var sites []model.CryptoProtocol
	for _, protocol := range report.Crypto.Protocols {
		// A configuration site carries the resolved fields in its
		// properties, which the generic TLS record the type selector
		// produces does not.
		if protocol.Symbol == "crypto/tls.Config" && protocol.Properties != nil {
			sites = append(sites, protocol)
		}
	}
	if len(sites) != 6 {
		t.Fatalf("expected 6 tls.Config sites (listener, hardened, fromSetting, two assignments, legacyCeiling), got %d: %#v", len(sites), report.Crypto.Protocols)
	}
	byLine := map[int]model.CryptoProtocol{}
	for _, site := range sites {
		if _, seen := byLine[site.Range.Start.Line]; seen {
			t.Fatalf("two sites on line %d: %#v", site.Range.Start.Line, sites)
		}
		if !strings.HasSuffix(site.Range.Start.Filename, "main.go") {
			t.Fatalf("site names %q, want main.go", site.Range.Start.Filename)
		}
		if site.Type != "tls" || site.Name != "TLS" {
			t.Fatalf("expected a TLS protocol record, got %#v", site)
		}
		byLine[site.Range.Start.Line] = site
	}
	listener, ok := byLine[22]
	if !ok {
		t.Fatalf("no site at line 22 (the listener literal), sites: %#v", sites)
	}
	wantProperties := map[string]string{
		"minVersion":             "1.0",
		"minVersionSource":       "constant",
		"curvePreferences":       "x25519,secp256r1",
		"curvePreferencesSource": "constant",
		"cipherSuites":           "TLS_RSA_WITH_AES_128_CBC_SHA,TLS_AES_128_GCM_SHA256",
		"cipherSuitesSource":     "constant",
	}
	for key, want := range wantProperties {
		if listener.Properties[key] != want {
			t.Fatalf("listener site %s = %q, want %q (all: %#v)", key, listener.Properties[key], want, listener.Properties)
		}
	}
	if _, ok := listener.Properties["maxVersion"]; ok {
		t.Fatalf("listener site sets no max version but has the key: %#v", listener.Properties)
	}
	hardened, ok := byLine[31]
	if !ok {
		t.Fatalf("no site at line 31 (the hardened literal), sites: %#v", sites)
	}
	for key, want := range map[string]string{"minVersion": "1.3", "maxVersion": "1.3", "maxVersionSource": "literal"} {
		if hardened.Properties[key] != want {
			t.Fatalf("hardened site %s = %q, want %q (all: %#v)", key, hardened.Properties[key], want, hardened.Properties)
		}
	}
	runtimeVersion, ok := byLine[54]
	if !ok {
		t.Fatalf("no site at line 54 (the fromSetting literal), sites: %#v", sites)
	}
	if runtimeVersion.Properties["maxVersion"] != "unknown" || runtimeVersion.Properties["maxVersionSource"] != "unknown" {
		t.Fatalf("a runtime version must be reported unknown, got %#v", runtimeVersion.Properties)
	}
	minAssign, ok := byLine[60]
	if !ok {
		t.Fatalf("no site at line 60 (the MinVersion assignment), sites: %#v", sites)
	}
	if minAssign.Properties["minVersion"] != "1.1" {
		t.Fatalf("MinVersion assignment = %q, want 1.1 (all: %#v)", minAssign.Properties["minVersion"], minAssign.Properties)
	}
	curveAssign, ok := byLine[61]
	if !ok {
		t.Fatalf("no site at line 61 (the CurvePreferences assignment), sites: %#v", sites)
	}
	if curveAssign.Properties["curvePreferences"] != "unknown" || curveAssign.Properties["curvePreferencesSource"] != "unknown" {
		t.Fatalf("a runtime group list must be reported unknown, got %#v", curveAssign.Properties)
	}
	ceiling, ok := byLine[80]
	if !ok {
		t.Fatalf("no site at line 80 (the legacyCeiling literal), sites: %#v", sites)
	}
	if ceiling.Properties["minVersion"] != "ssl3.0" || ceiling.Properties["maxVersion"] != "1.1" {
		t.Fatalf("legacyCeiling site = %#v, want minVersion ssl3.0 and maxVersion 1.1", ceiling.Properties)
	}
	// The legacy finding fires once per field below TLS 1.2, at its site,
	// and nowhere else. The MinVersion of requestConfig is another type.
	type legacy struct {
		line           int
		field, version string
	}
	want := map[legacy]bool{{22, "MinVersion", "1.0"}: true, {60, "MinVersion", "1.1"}: true, {80, "MinVersion", "ssl3.0"}: true, {80, "MaxVersion", "1.1"}: true}
	got := map[legacy]bool{}
	for _, finding := range report.Crypto.Findings {
		if finding.RuleID != "GOLEM-CRYPTO-TLS-LEGACY-VERSION" {
			continue
		}
		if finding.Properties["type"] != "crypto/tls.Config" {
			t.Fatalf("legacy-version finding misses its type: %#v", finding.Properties)
		}
		got[legacy{finding.Range.Start.Line, finding.Properties["field"], finding.Properties["version"]}] = true
	}
	if len(got) != len(want) {
		t.Fatalf("legacy-version findings %v, want %v", got, want)
	}
	for key := range want {
		if !got[key] {
			t.Fatalf("legacy-version findings %v, want %v", got, want)
		}
	}
	// The main module's GODEBUG settings are on the crypto properties with
	// the line that states each one: go.mod's single-line form (with a
	// trailing comment), its block form, and the //go:debug directive. The
	// dependency's tlsmlkem=1 has no effect on the program and is not read.
	properties := report.Crypto.Properties
	if properties["godebug:tlsmlkem"] != "0" || properties["godebug:tlssecpmlkem"] != "0" {
		t.Fatalf("godebug settings = %#v, want tlsmlkem=0 and tlssecpmlkem=0 only", properties)
	}
	for key, suffixes := range map[string][]string{
		"godebug:tlsmlkem:sources":     {"tlsconfig/go.mod:5", "tlsconfig/main.go:1"},
		"godebug:tlssecpmlkem:sources": {"tlsconfig/go.mod:8"},
	} {
		sources := strings.Split(properties[key], ";")
		if len(sources) != len(suffixes) {
			t.Fatalf("%s = %q, want one source per setting site %v", key, properties[key], suffixes)
		}
		for _, suffix := range suffixes {
			found := false
			for _, source := range sources {
				if strings.HasSuffix(filepath.ToSlash(source), suffix) {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s = %q does not name %s", key, properties[key], suffix)
			}
		}
	}
}
