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
		if _, seen := assets[asset.Name]; seen {
			t.Fatalf("more than one algorithm asset named %s: %#v", asset.Name, report.Crypto.Assets)
		}
		assets[asset.Name] = asset
	}
	want := map[string]string{
		"sha-1":        "1.3.14.3.2.26",
		"HMAC-SHA-256": "1.2.840.113549.2.9",
		"ecdsa":        "1.2.840.10045.2.1",
		"ML-DSA-44":    "2.16.840.1.101.3.4.3.17",
	}
	for name, oid := range want {
		asset, ok := assets[name]
		if !ok {
			t.Fatalf("expected an algorithm asset named %s, got %#v", name, report.Crypto.Assets)
		}
		if asset.OID != oid {
			t.Fatalf("asset %s carries OID %q, want %q", name, asset.OID, oid)
		}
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
	if asset, ok := assets["hmacSHA"]; ok {
		t.Fatalf("the invented hmacSHA name is still emitted: %#v", asset)
	}
	// The sha-1 use is a weak-hash finding that names its asset.
	var sha1AssetID string
	for _, asset := range report.Crypto.Assets {
		if asset.Name == "sha-1" {
			sha1AssetID = asset.ID
		}
	}
	var weakSeen bool
	for _, finding := range report.Crypto.Findings {
		if finding.RuleID == "GOLEM-CRYPTO-WEAK-SHA1" {
			if finding.AssetID != sha1AssetID || sha1AssetID == "" {
				t.Fatalf("weak-SHA1 finding does not link the sha-1 asset: finding %#v asset %#v", finding, sha1AssetID)
			}
			weakSeen = true
		}
	}
	if !weakSeen {
		t.Fatalf("expected a GOLEM-CRYPTO-WEAK-SHA1 finding, got %#v", report.Crypto.Findings)
	}
	// The HMAC operation carries the hash the call named and links its asset.
	hmacAsset, ok := assets["HMAC-SHA-256"]
	if !ok {
		t.Fatal("expected the HMAC-SHA-256 asset")
	}
	var hmacSeen bool
	for _, operation := range report.Crypto.Operations {
		if operation.Symbol == "crypto/hmac.New" {
			if operation.Algorithm != "HMAC-SHA-256" || operation.AssetID != hmacAsset.ID {
				t.Fatalf("hmac.New operation did not take the hash from its argument: %#v", operation)
			}
			hmacSeen = true
		}
	}
	if !hmacSeen {
		t.Fatalf("expected a crypto/hmac.New operation, got %#v", report.Crypto.Operations)
	}
}
