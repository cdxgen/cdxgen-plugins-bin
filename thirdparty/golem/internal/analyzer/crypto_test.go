package analyzer

import (
	"path/filepath"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// TestAnalyzeCryptoOIDClassification covers the classifications the
// registries pin per call argument: the hash behind hmac.New, the plain
// ECDSA a signature call yields, and the ML-DSA parameter set the call
// states. The registry values themselves are held by
// TestCryptoOIDsMatchRegistry and its siblings.
func TestAnalyzeCryptoOIDClassification(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "crypto"), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	assets := map[string]model.CryptoAsset{}
	for _, asset := range report.Crypto.Assets {
		if asset.AssetType != "algorithm" {
			continue
		}
		if _, seen := assets[asset.ID]; seen {
			t.Fatalf("two algorithm assets share the id %s: %#v", asset.ID, report.Crypto.Assets)
		}
		assets[asset.ID] = asset
	}
	byName := map[string][]model.CryptoAsset{}
	for _, asset := range assets {
		byName[asset.Name] = append(byName[asset.Name], asset)
	}
	// cdxgen merges the per-function records into one component, so every
	// sha-1 record must carry the same OID.
	for _, asset := range byName["sha-1"] {
		if asset.OID != "1.3.14.3.2.26" {
			t.Fatalf("sha-1 asset carries OID %q, want 1.3.14.3.2.26: %#v", asset.OID, asset)
		}
	}
	if len(byName["sha-1"]) != 3 {
		t.Fatalf("expected a sha-1 asset per enclosing function, got %#v", byName["sha-1"])
	}
	for _, asset := range byName["HMAC-SHA-256"] {
		if asset.OID != "1.2.840.113549.2.9" {
			t.Fatalf("HMAC-SHA-256 asset carries OID %q, want 1.2.840.113549.2.9: %#v", asset.OID, asset)
		}
	}
	if len(byName["HMAC-SHA-256"]) != 1 {
		t.Fatalf("expected one HMAC-SHA-256 asset, got %#v", byName["HMAC-SHA-256"])
	}
	for _, asset := range byName["ecdsa"] {
		if asset.OID != "1.2.840.10045.2.1" {
			t.Fatalf("ecdsa asset carries OID %q, want 1.2.840.10045.2.1: %#v", asset.OID, asset)
		}
	}
	if len(byName["ecdsa"]) != 1 {
		t.Fatalf("expected one ecdsa asset, got %#v", byName["ecdsa"])
	}
	for _, asset := range byName["ML-DSA-44"] {
		if asset.OID != "2.16.840.1.101.3.4.3.17" {
			t.Fatalf("ML-DSA-44 asset carries OID %q, want 2.16.840.1.101.3.4.3.17: %#v", asset.OID, asset)
		}
	}
	if _, ok := byName["ML-DSA"]; ok {
		t.Fatalf("GenerateKey's parameter set is visible at the call, yet a family-level ML-DSA asset was emitted: %#v", byName["ML-DSA"])
	}
	// The OIDs the issue calls out as guesses must not appear anywhere.
	for _, asset := range report.Crypto.Assets {
		if asset.OID == "2.16.840.1.113719.1.2.8.82" {
			t.Fatalf("SHA-1 still carries the Novell-arc OID: %#v", asset)
		}
		if asset.OID == "1.3.6.1.5.5.8.1.2" {
			t.Fatalf("HMAC still carries the ISAKMP OID: %#v", asset)
		}
		if asset.OID == "1.2.840.10045.4.3.2" {
			t.Fatalf("ECDSA still carries an ecdsa-with-SHA256 OID: %#v", asset)
		}
	}
	if _, ok := byName["hmacSHA"]; ok {
		t.Fatalf("the invented hmacSHA name is still emitted: %#v", byName["hmacSHA"])
	}
	// Every sha-1 use is a weak-hash finding that names its asset.
	weakSeen := 0
	for _, finding := range report.Crypto.Findings {
		if finding.RuleID != "GOLEM-CRYPTO-WEAK-SHA1" {
			continue
		}
		asset, ok := assets[finding.AssetID]
		if !ok || asset.Name != "sha-1" || asset.OID != "1.3.14.3.2.26" {
			t.Fatalf("weak-SHA1 finding links %#v, which is not a sha-1 asset", finding.AssetID)
		}
		weakSeen++
	}
	if weakSeen != 3 {
		t.Fatalf("expected a GOLEM-CRYPTO-WEAK-SHA1 finding per sha-1 use, got %d of %#v", weakSeen, report.Crypto.Findings)
	}
	// The HMAC operation carries the hash the call named and links its asset.
	hmacAsset := byName["HMAC-SHA-256"][0]
	hmacSeen := 0
	for _, operation := range report.Crypto.Operations {
		if operation.Symbol == "crypto/hmac.New" {
			if operation.Algorithm != "HMAC-SHA-256" || operation.AssetID != hmacAsset.ID {
				t.Fatalf("hmac.New operation did not take the hash from its argument: %#v", operation)
			}
			hmacSeen++
		}
	}
	if hmacSeen != 1 {
		t.Fatalf("expected one crypto/hmac.New operation, got %d of %#v", hmacSeen, report.Crypto.Operations)
	}
}

// TestAnalyzeCryptoEnclosingFunctions covers the enclosing function the
// crypto items carry: one function per use, in the call graph's symbol
// form, across plain functions, a method and a function literal.
func TestAnalyzeCryptoEnclosingFunctions(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "crypto"), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	want := map[string][]string{
		"crypto/sha1.Sum":          {"example.com/golem/crypto.checksum", "example.com/golem/crypto.legacyToken", "example.com/golem/crypto.withFallback"},
		"crypto/sha256.New":        {"example.com/golem/crypto.tag"},
		"crypto/hmac.New":          {"example.com/golem/crypto.tag"},
		"crypto/ecdsa.SignASN1":    {"(*example.com/golem/crypto.signer).sign"},
		"crypto/mldsa.GenerateKey": {"example.com/golem/crypto.quantumKey"},
		"crypto/mldsa.MLDSA44":     {"example.com/golem/crypto.quantumKey"},
	}
	functions := map[string][]string{}
	for _, operation := range report.Crypto.Operations {
		if operation.Function == "" {
			t.Fatalf("operation %s carries no enclosing function: %#v", operation.Symbol, operation)
		}
		functions[operation.Symbol] = append(functions[operation.Symbol], operation.Function)
	}
	for symbol, wantFunctions := range want {
		got := functions[symbol]
		if len(got) != len(wantFunctions) {
			t.Fatalf("operations for %s carry %#v, want %#v", symbol, got, wantFunctions)
		}
		for _, function := range wantFunctions {
			found := false
			for _, candidate := range got {
				if candidate == function {
					found = true
				}
			}
			if !found {
				t.Fatalf("operations for %s carry %#v, want %#v", symbol, got, wantFunctions)
			}
		}
	}
	for _, asset := range report.Crypto.Assets {
		if asset.Function == "" {
			t.Fatalf("asset %s carries no enclosing function: %#v", asset.Name, asset)
		}
	}
}

// TestCryptoFunctionsJoinCallGraph guards the symbol form: every enclosing
// function a crypto item names must also be a call graph node, so a
// consumer joins the two by string equality.
func TestCryptoFunctionsJoinCallGraph(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "crypto"), IncludeLocal: true, CallGraphMode: "static", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil || report.CallGraph == nil {
		t.Fatal("expected crypto evidence and a call graph")
	}
	nodes := map[string]bool{}
	for _, node := range report.CallGraph.Nodes {
		nodes[node.ID] = true
	}
	joined := 0
	for _, asset := range report.Crypto.Assets {
		if !nodes[asset.Function] {
			t.Fatalf("asset %s names enclosing function %q, which the call graph has no node for", asset.Name, asset.Function)
		}
		joined++
	}
	for _, operation := range report.Crypto.Operations {
		if !nodes[operation.Function] {
			t.Fatalf("operation %s names enclosing function %q, which the call graph has no node for", operation.Symbol, operation.Function)
		}
		joined++
	}
	if joined == 0 {
		t.Fatal("expected crypto items joined to the call graph")
	}
}
