package analyzer

import (
	"fmt"
	"path/filepath"
	"strings"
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
	if len(byName["sha-1"]) != 5 {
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
	// A hash the call does not name leaves a plain HMAC without an OID.
	if len(byName["HMAC"]) != 1 || byName["HMAC"][0].OID != "" {
		t.Fatalf("expected one plain HMAC asset without an OID, got %#v", byName["HMAC"])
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
	if weakSeen != 5 {
		t.Fatalf("expected a GOLEM-CRYPTO-WEAK-SHA1 finding per sha-1 use, got %d of %#v", weakSeen, report.Crypto.Findings)
	}
	// The HMAC operation carries the hash the call named and links its asset.
	hmacAsset := byName["HMAC-SHA-256"][0]
	hmacSeen := 0
	for _, operation := range report.Crypto.Operations {
		if operation.Symbol != "crypto/hmac.New" {
			continue
		}
		hmacSeen++
		if operation.Function == "example.com/golem/crypto.opaqueMAC" {
			if operation.Algorithm != "HMAC" || operation.AssetID != byName["HMAC"][0].ID {
				t.Fatalf("hmac.New with an unnamed hash must stay a plain HMAC: %#v", operation)
			}
			continue
		}
		if operation.Algorithm != "HMAC-SHA-256" || operation.AssetID != hmacAsset.ID {
			t.Fatalf("hmac.New operation did not take the hash from its argument: %#v", operation)
		}
	}
	if hmacSeen != 2 {
		t.Fatalf("expected two crypto/hmac.New operations, got %d of %#v", hmacSeen, report.Crypto.Operations)
	}
}

// TestAnalyzeCryptoEnclosingFunctions covers the enclosing function each
// crypto use carries, in the call graph's node-name form: plain functions,
// pointer and value receivers, a generic function, a declared init, the
// package initializer, function literals (numbered, and nested), the body
// of a range-over-func loop, and a literal in a package-level initializer.
func TestAnalyzeCryptoEnclosingFunctions(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "crypto"), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	const p = "example.com/golem/crypto."
	// Written from the fixture by hand: symbol at its line, and the function
	// go/ssa names for the code around it.
	want := map[string]string{
		"crypto/sha1.Sum@20":          p + "checksum",
		"crypto/sha1.Sum@26":          p + "legacyToken",
		"crypto/sha256.New@30":        p + "tag",
		"crypto/hmac.New@30":          p + "tag",
		"crypto/ecdsa.SignASN1@37":    "(*" + p + "signer).sign",
		"crypto/mldsa.GenerateKey@41": p + "quantumKey",
		"crypto/mldsa.MLDSA44@41":     p + "quantumKey",
		"crypto/sha1.Sum@48":          p + "withFallback$1",
		"crypto/sha1.Sum@55":          p + "init",
		"crypto/sha256.Sum256@59":     p + "init#1",
		"crypto/sha256.Sum256@66":     "(" + p + "digester).digest",
		"crypto/sha256.Sum256@71":     p + "generic",
		"crypto/md5.Sum@78":           p + "twoLiterals$1",
		"crypto/sha1.Sum@82":          p + "twoLiterals$2$1",
		"crypto/sha256.Sum256@99":     p + "rangeOverFunc$1",
		"crypto/md5.Sum@108":          p + "init$1",
		"crypto/hmac.New@123":         p + "opaqueMAC",
		"crypto/sha256.New@123":       p + "opaqueMAC$1",
	}
	got := map[string]string{}
	for _, operation := range report.Crypto.Operations {
		key := fmt.Sprintf("%s@%d", operation.Symbol, operation.Range.Start.Line)
		if _, dup := got[key]; dup {
			t.Fatalf("two operations at %s", key)
		}
		got[key] = operation.Function
	}
	for key, function := range want {
		if got[key] != function {
			t.Errorf("operation %s carries function %q, want %q", key, got[key], function)
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			t.Errorf("unexpected operation %s (function %q); add it to the expectations", key, got[key])
		}
	}
	for _, asset := range report.Crypto.Assets {
		if asset.AssetType == "algorithm" && asset.Function == "" {
			t.Errorf("asset %s carries no enclosing function: %#v", asset.Name, asset)
		}
	}
}

// TestCryptoFunctionsJoinCallGraph guards the symbol form against the real
// call graph. The CHA graph holds a node for every function, so every
// enclosing function a crypto item names must be one, at the line of the
// code that holds the use. The static graph, which cdxgen asks for, only
// holds functions with a static call edge; a literal called through a
// value is absent there, and dropping the trailing $N segments reaches the
// declared function that holds it, which the graph does carry.
func TestCryptoFunctionsJoinCallGraph(t *testing.T) {
	for _, mode := range []string{"cha", "static"} {
		report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "crypto"), IncludeLocal: true, CallGraphMode: mode, ToolVersion: "test"})
		if err != nil {
			t.Fatal(err)
		}
		if report.Crypto == nil || report.CallGraph == nil {
			t.Fatal("expected crypto evidence and a call graph")
		}
		nodes := map[string]model.CallGraphNode{}
		for _, node := range report.CallGraph.Nodes {
			nodes[node.ID] = node
		}
		check := func(kind, name, function string, line int) {
			if mode == "static" {
				function = strings.Split(function, "$")[0]
			}
			node, ok := nodes[function]
			if !ok {
				t.Errorf("%s: %s %s names enclosing function %q, which the call graph has no node for", mode, kind, name, function)
				return
			}
			// A declared function's node sits at its name, a literal's at
			// its func keyword; either way at or before the use. The
			// package initializer has no position.
			if node.Position.Line > line {
				t.Errorf("%s: %s %s at line %d names %q, whose node starts later at line %d", mode, kind, name, line, function, node.Position.Line)
			}
		}
		for _, asset := range report.Crypto.Assets {
			if asset.Function != "" {
				check("asset", asset.Name, asset.Function, asset.Range.Start.Line)
			}
		}
		for _, operation := range report.Crypto.Operations {
			check("operation", operation.Symbol, operation.Function, operation.Range.Start.Line)
		}
	}
}
