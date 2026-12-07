package analyzer

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// TestAnalyzeTLSConfigSites covers the crypto/tls.Config fields one
// configuration site sets, from a literal and from assignments, in
// testdata/tlsconfig. The legacy-version finding fires per site whose
// MinVersion is below TLS 1.2, and a same-named field on another type stays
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
	if len(sites) != 5 {
		t.Fatalf("expected 5 tls.Config sites (listener, hardened, fromSetting, two assignments), got %d: %#v", len(sites), report.Crypto.Protocols)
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
	listener, ok := byLine[20]
	if !ok {
		t.Fatalf("no site at line 20 (the listener literal), sites: %#v", sites)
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
	hardened, ok := byLine[29]
	if !ok {
		t.Fatalf("no site at line 29 (the hardened literal), sites: %#v", sites)
	}
	for key, want := range map[string]string{"minVersion": "1.3", "maxVersion": "1.3", "maxVersionSource": "literal"} {
		if hardened.Properties[key] != want {
			t.Fatalf("hardened site %s = %q, want %q (all: %#v)", key, hardened.Properties[key], want, hardened.Properties)
		}
	}
	runtimeVersion, ok := byLine[52]
	if !ok {
		t.Fatalf("no site at line 52 (the fromSetting literal), sites: %#v", sites)
	}
	if runtimeVersion.Properties["maxVersion"] != "unknown" || runtimeVersion.Properties["maxVersionSource"] != "unknown" {
		t.Fatalf("a runtime version must be reported unknown, got %#v", runtimeVersion.Properties)
	}
	minAssign, ok := byLine[58]
	if !ok {
		t.Fatalf("no site at line 58 (the MinVersion assignment), sites: %#v", sites)
	}
	if minAssign.Properties["minVersion"] != "1.1" {
		t.Fatalf("MinVersion assignment = %q, want 1.1 (all: %#v)", minAssign.Properties["minVersion"], minAssign.Properties)
	}
	curveAssign, ok := byLine[59]
	if !ok {
		t.Fatalf("no site at line 59 (the CurvePreferences assignment), sites: %#v", sites)
	}
	if curveAssign.Properties["curvePreferences"] != "unknown" || curveAssign.Properties["curvePreferencesSource"] != "unknown" {
		t.Fatalf("a runtime group list must be reported unknown, got %#v", curveAssign.Properties)
	}
	// The legacy finding fires for the two sites below TLS 1.2 and nowhere
	// else. The MinVersion of requestConfig (line 58) is another type.
	findings := map[string]model.CryptoFinding{}
	for _, finding := range report.Crypto.Findings {
		if finding.RuleID == "GOLEM-CRYPTO-TLS-LEGACY-MINVERSION" {
			findings[finding.Properties["version"]] = finding
			if finding.Range.Start.Line != 20 && finding.Range.Start.Line != 58 {
				t.Fatalf("legacy-version finding at unexpected line %d: %#v", finding.Range.Start.Line, finding)
			}
			for _, key := range []string{"field", "type"} {
				if finding.Properties[key] == "" {
					t.Fatalf("legacy-version finding misses %s: %#v", key, finding.Properties)
				}
			}
		}
	}
	if len(findings) != 2 || findings["1.0"].ID == "" || findings["1.1"].ID == "" {
		t.Fatalf("expected legacy findings for 1.0 and 1.1, got %#v", findings)
	}
	// The module's tlsmlkem GODEBUG setting is on the crypto properties, at
	// the go.mod line and the //go:debug directive line.
	properties := report.Crypto.Properties
	if properties["godebug:tlsmlkem"] != "0" {
		t.Fatalf("godebug:tlsmlkem = %q, want 0 (all: %#v)", properties["godebug:tlsmlkem"], properties)
	}
	sources := strings.Split(properties["godebug:tlsmlkem:sources"], ";")
	if len(sources) != 2 {
		t.Fatalf("expected a source per setting site, got %q", properties["godebug:tlsmlkem:sources"])
	}
	for _, suffix := range []string{"go.mod:5", "main.go:1"} {
		found := false
		for _, source := range sources {
			if strings.HasSuffix(source, suffix) {
				found = true
			}
		}
		if !found {
			t.Fatalf("sources %q do not name %s", properties["godebug:tlsmlkem:sources"], suffix)
		}
	}
}
