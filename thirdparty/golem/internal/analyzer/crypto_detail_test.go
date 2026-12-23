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

const cryptoDetailFixture = "../../testdata/cryptodetail"

// useKey is the line of the fixture that states a use, found by the text of
// the line so that the expectations read against the source.
func useKey(t *testing.T, file, text string, occurrence int) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(cryptoDetailFixture, file))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == text {
			if seen++; seen == occurrence {
				return fmt.Sprintf("%s:%d", file, i+1)
			}
		}
	}
	t.Fatalf("%s has no line %q number %d", file, text, occurrence)
	return ""
}

func cryptoDetailReport(t *testing.T, callGraph string) *model.Report {
	t.Helper()
	report, err := Analyze(Options{Dir: filepath.FromSlash(cryptoDetailFixture), IncludeLocal: true, CallGraphMode: callGraph, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	return report
}

func at(r model.Range) string {
	return fmt.Sprintf("%s:%d", filepath.Base(r.Start.Filename), r.Start.Line)
}

// TestCryptoValues holds what each generating, signing and issuing call of
// the fixture proves: every value that reaches it, and none when one way of
// reaching it is unknown.
func TestCryptoValues(t *testing.T) {
	report := cryptoDetailReport(t, "none")
	got := map[string][]string{}
	for _, operation := range report.Crypto.Operations {
		switch operation.OperationType {
		case "key-generation", "sign", "parse", "issue-certificate", "request-certificate":
		case "key-agreement":
			if operation.Symbol != "crypto/ecdh.ECDH" {
				continue
			}
		default:
			continue
		}
		value := operation.Algorithm
		if isCA, ok := operation.Properties["isCA"]; ok {
			value += " isCA=" + isCA
		}
		got[at(operation.Range)] = append(got[at(operation.Range)], value)
	}
	for _, values := range got {
		sort.Strings(values)
	}
	const rsaCall = "_, _ = rsa.GenerateKey(rand.Reader, bits)"
	cases := []struct {
		file, text string
		occurrence int
		want       []string
	}{
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, 2048)", 1, []string{"RSA-2048"}},
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, rsaBits)", 1, []string{"RSA-4096"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", 1, []string{"ECDSA-P256"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)", 1, []string{"ECDSA-P384"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)", 1, []string{"ECDSA-P521"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(elliptic.P224(), rand.Reader)", 1, []string{"ECDSA-P224"}},
		{"main.go", "_, _ = ecdh.X25519().GenerateKey(rand.Reader)", 1, []string{"curveX25519"}},
		{"main.go", "_, _ = ecdh.P384().GenerateKey(rand.Reader)", 1, []string{"ECDH-P384"}},
		// A variable, a method on a curve held in one, and a shared secret.
		{"main.go", rsaCall, 1, []string{"RSA-3072"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(curve, rand.Reader)", 1, []string{"ECDSA-P521"}},
		{"main.go", "key, _ := agreement.GenerateKey(rand.Reader)", 1, []string{"ECDH-P256"}},
		{"main.go", "peer, _ := agreement.NewPublicKey(nil)", 1, []string{"ECDH-P256"}},
		{"main.go", "_, _ = key.ECDH(peer)", 1, []string{"ECDH-P256"}},
		// Fields, a result and parameters.
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, o.bits)", 1, []string{"RSA-2048"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(o.curve, rand.Reader)", 1, []string{"ECDSA-P384"}},
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, modulus())", 1, []string{"RSA-7680"}},
		{"main.go", rsaCall, 2, []string{"RSA-1024"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(curve, rand.Reader)", 2, []string{"ECDSA-P256", "ECDSA-P384"}},
		// Every proven value of a branch, and nothing when one is unknown.
		{"main.go", rsaCall, 3, []string{"RSA-2048", "RSA-4096"}},
		{"main.go", rsaCall, 4, []string{"rsa"}},
		{"main.go", rsaCall, 5, []string{"rsa"}},
		{"main.go", "_, _ = ecdsa.GenerateKey(curveNamed(os.Getenv(\"CURVE\")), rand.Reader)", 1, []string{"ecdsa"}},
		{"main.go", rsaCall, 6, []string{"rsa"}},
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, packageBits)", 1, []string{"RSA-2048"}},
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, changedBits)", 1, []string{"rsa"}},
		{"main.go", rsaCall, 7, []string{"rsa"}},
		{"main.go", rsaCall, 8, []string{"rsa"}},
		{"main.go", rsaCall, 9, []string{"rsa"}},
		{"main.go", "_, _ = rsa.GenerateKey(rand.Reader, o.bits)", 2, []string{"rsa"}},
		// Signing and certificate issuing.
		{"main.go", "_, _ = ecdsa.SignASN1(rand.Reader, key, sum[:])", 1, []string{"ECDSA-P384"}},
		{"main.go", "_, _ = x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)", 1, []string{"ML-DSA-65 isCA=true"}},
		{"main.go", "_, _ = x509.CreateCertificate(rand.Reader, &template, parent, &key.PublicKey, key)", 1, []string{"RSA-3072 isCA=false"}},
		{"main.go", "_, _ = x509.CreateCertificate(rand.Reader, template, template, nil, signer)", 1, []string{"X.509 certificate"}},
		{"main.go", "_, _ = x509.CreateCertificate(rand.Reader, &authority, parent, nil, key)", 1, []string{"Ed25519 isCA=true"}},
		{"main.go", "_, _ = x509.CreateCertificate(rand.Reader, &changed, parent, nil, key)", 1, []string{"Ed25519"}},
		{"main.go", "_, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)", 1, []string{"Ed25519"}},
		{"main.go", "_, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)", 2, []string{"ECDSA-P256"}},
		// Dot imports and aliases.
		{"dot.go", "_, _ = GenerateKey(rand.Reader, 2048)", 1, []string{"RSA-2048"}},
		{"dot.go", "_, _ = ecdsa.GenerateKey(other.P521(), rand.Reader)", 1, []string{"ECDSA-P521"}},
		{"main.go", "_, _ = mldsa.GenerateKey(set)", 1, []string{"ML-DSA-87"}},
	}
	for _, c := range cases {
		key := useKey(t, c.file, c.text, c.occurrence)
		if strings.Join(got[key], ",") != strings.Join(c.want, ",") {
			t.Errorf("%s %q: got %v, want %v", key, c.text, got[key], c.want)
		}
	}
	// An issuing call stays a use of a certificate and its public key, as
	// well as an operation of the signing algorithm.
	issuing := useKey(t, "main.go", "_, _ = x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)", 1)
	used, publicKey := false, false
	for _, operation := range report.Crypto.Operations {
		used = used || at(operation.Range) == issuing && operation.OperationType == "use" && operation.Algorithm == "X.509 certificate"
	}
	for _, value := range report.Crypto.Materials {
		publicKey = publicKey || at(value.Range) == issuing && value.Type == "public-key"
	}
	if !used || !publicKey {
		t.Errorf("%s: certificate use %v, public key %v", issuing, used, publicKey)
	}
	// The local type with the names of the standard functions states nothing.
	for _, text := range []string{"localKeys{}.GenerateKey(rand.Reader, 1024)", "localKeys{}.CreateCertificate(nil)", "sha1.Sum(nil)"} {
		key := useKey(t, "dot.go", text, 1)
		for _, operation := range report.Crypto.Operations {
			if at(operation.Range) == key {
				t.Errorf("%s %q: unexpected %s %s", key, text, operation.OperationType, operation.Algorithm)
			}
		}
	}
}

// TestCryptoCurvesAndMaterial holds the registered identifiers of the curves
// and ties each key to its algorithm, size and curve.
func TestCryptoCurvesAndMaterial(t *testing.T) {
	report := cryptoDetailReport(t, "static")
	oids := map[string]string{
		"ECDSA-P256": "1.2.840.10045.3.1.7", "ECDSA-P384": "1.3.132.0.34", "ECDSA-P521": "1.3.132.0.35",
		"ECDH-P256": "1.2.840.10045.3.1.7", "ECDH-P384": "1.3.132.0.34", "curveX25519": "1.3.101.110",
		"RSA-2048": "1.2.840.113549.1.1.1", "ecdsa": "1.2.840.10045.2.1", "rsa": "2.5.8.1.1",
		"ML-DSA-65": "2.16.840.1.101.3.4.3.18",
	}
	assets := map[string]model.CryptoAsset{}
	for _, asset := range report.Crypto.Assets {
		assets[asset.ID] = asset
		if want, ok := oids[asset.Name]; ok && asset.OID != want {
			t.Errorf("%s %s carries OID %q, want %q", at(asset.Range), asset.Name, asset.OID, want)
		}
	}
	material := map[string]model.CryptoMaterial{}
	for _, value := range report.Crypto.Materials {
		material[at(value.Range)+" "+value.Type+" "+value.Properties["algorithm"]] = value
		if id := value.Properties["assetId"]; id != "" && assets[id].Name != value.Properties["algorithm"] {
			t.Errorf("material at %s names %q and asset %q", at(value.Range), value.Properties["algorithm"], assets[id].Name)
		}
	}
	for key, property := range map[string][2]string{
		useKey(t, "main.go", "_, _ = rsa.GenerateKey(rand.Reader, 2048)", 1) + " private-key RSA-2048":                {"keySize", "2048"},
		useKey(t, "main.go", "_, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)", 1) + " private-key ECDSA-P384": {"curve", "P-384"},
		useKey(t, "main.go", "_, _ = ecdh.X25519().GenerateKey(rand.Reader)", 1) + " private-key curveX25519":         {"curve", "X25519"},
		useKey(t, "main.go", "_, _ = key.ECDH(peer)", 1) + " shared-secret ECDH-P256":                                 {"curve", "P-256"},
		useKey(t, "main.go", "peer, _ := agreement.NewPublicKey(nil)", 1) + " public-key ECDH-P256":                   {"curve", "P-256"},
	} {
		value, ok := material[key]
		if !ok || value.Properties[property[0]] != property[1] {
			t.Errorf("material %s: got %v, want %s=%s", key, value.Properties, property[0], property[1])
		}
	}
	// The curve constructor names an algorithm and holds no key.
	for _, value := range report.Crypto.Materials {
		if value.Symbol == "crypto/ecdh.X25519" {
			t.Errorf("ecdh.X25519() is recorded as a %s at %s", value.Type, at(value.Range))
		}
	}
}

// TestEndpointHandlerFunction names the declared function behind a route
// handler, the way the call graph names it.
func TestEndpointHandlerFunction(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "endpoints-nethttp"), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	named := 0
	for _, endpoint := range report.APIEndpoints {
		function := endpoint.Properties["handlerFunction"]
		if function == "" {
			continue
		}
		named++
		if !strings.HasSuffix(function, "."+endpoint.Handler[strings.LastIndex(endpoint.Handler, ".")+1:]) {
			t.Errorf("handler %q is named %q", endpoint.Handler, function)
		}
	}
	if named == 0 {
		t.Fatal("no endpoint names its handler function")
	}
}
