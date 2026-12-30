package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// The fixtures in testdata/nonconformant are the lab of cdxgen issue 4929:
// certificates that each bend one field of an otherwise valid certificate,
// made by gen.mjs and containers.sh (see the README there). Every
// expectation below comes from the table in the issue's specification, whose
// columns were produced with OpenSSL 4.1.0, Go 1.27.4's crypto/x509 and Node
// 26.13.1, and the digests come from the manifest the generator wrote, not
// from this reader.

const nonconformantDir = "testdata/nonconformant"

type singleExpectation struct {
	issues  string // comma-separated parse issues; empty means parsed
	keyName string
	keyBits int
	name    string // empty means the file's base name
}

// refusedCertificates lists the 45 generated certificates crypto/x509 refuses
// (plus the two files of the issue), with the code each one maps to.
var refusedCertificates = map[string]singleExpectation{
	"ber-indefinite":                 {issues: "non-der-encoding", name: "ber-long-length"},
	"ber-long-length":                {issues: "non-der-encoding"},
	"ec-brainpoolP256r1":             {issues: "ec-unsupported-curve", keyName: "ECDSA-brainpoolP256r1", keyBits: 256},
	"ec-brainpoolP384r1":             {issues: "ec-unsupported-curve", keyName: "ECDSA-brainpoolP384r1", keyBits: 384},
	"ec-brainpoolP512r1":             {issues: "ec-unsupported-curve", keyName: "ECDSA-brainpoolP512r1", keyBits: 512},
	"ec-secp256k1":                   {issues: "ec-unsupported-curve", keyName: "ECDSA-secp256k1", keyBits: 256},
	"ec-sm2":                         {issues: "ec-unsupported-curve", keyName: "SM2", keyBits: 256},
	"ec-p192":                        {issues: "ec-unsupported-curve", keyName: "ECDSA-P192", keyBits: 192},
	"ec-unknown-curve-oid":           {issues: "ec-unsupported-curve", keyName: "ECDSA", keyBits: 256},
	"ec-explicit-p256":               {issues: "ec-explicit-parameters", keyName: "ECDSA", keyBits: 256},
	"ec-compressed-point":            {issues: "ec-compressed-point", keyName: "ECDSA-P256", keyBits: 256},
	"ec-point-off-curve":             {issues: "ec-invalid-point", keyName: "ECDSA-P256", keyBits: 256},
	"rsa-no-null":                    {issues: "rsa-parameters-not-null"},
	"rsa-params-oid":                 {issues: "rsa-parameters-not-null"},
	"issue-no-null":                  {issues: "rsa-parameters-not-null", name: "no NULL parameters"},
	"rsa-exp-2p64plus1":              {issues: "rsa-exponent-out-of-range"},
	"rsa-exp-2p255plus1":             {issues: "rsa-exponent-out-of-range"},
	"rsa-exp-2p256plus1":             {issues: "rsa-exponent-out-of-range"},
	"issue-refused-exponent":         {issues: "rsa-exponent-out-of-range", name: "refused"},
	"rsa-exp-negative":               {issues: "rsa-exponent-not-positive"},
	"rsa-modulus-negative":           {issues: "rsa-modulus-not-positive", keyName: "RSA"},
	"rsa-bitstring-unused-bits":      {issues: "invalid-public-key", keyName: "RSA"},
	"rsa-modulus-nonminimal":         {issues: "invalid-public-key", keyName: "RSA-2048", keyBits: 2048},
	"rsa-exponent-nonminimal":        {issues: "invalid-public-key", keyName: "RSA-2048", keyBits: 2048},
	"ed25519-params":                 {issues: "invalid-public-key", keyName: "Ed25519", keyBits: 256},
	"ed25519-short":                  {issues: "invalid-public-key", keyName: "Ed25519", keyBits: 256},
	"ml-dsa-65-short":                {issues: "invalid-public-key", keyName: "ML-DSA-65"},
	"dsa-params-absent":              {issues: "invalid-public-key", keyName: "DSA"},
	"dsa-nonpositive-g":              {issues: "invalid-public-key", keyName: "DSA-2048", keyBits: 2048},
	"ber-in-name":                    {issues: "non-der-encoding"},
	"ber-in-extension":               {issues: "non-der-encoding"},
	"name-bmp-surrogate":             {issues: "invalid-name-string", name: "x\ufffd"},
	"name-bmp-noncharacter":          {issues: "invalid-name-string", name: "x\uffff"},
	"name-printable-at":              {issues: "invalid-name-string", name: "bad@printable"},
	"name-printable-underscore":      {issues: "invalid-name-string", name: "bad_printable"},
	"name-ia5-high":                  {issues: "invalid-name-string", name: "a�@b"},
	"name-utf8-invalid":              {issues: "invalid-name-string", name: "b��a"},
	"name-bmp-odd":                   {issues: "invalid-name-string", name: "b�"},
	"ext-duplicate":                  {issues: "duplicate-extension:2.5.29.19"},
	"ext-san-ip-5-bytes":             {issues: "invalid-extension:2.5.29.17"},
	"ext-san-email-nonascii":         {issues: "invalid-extension:2.5.29.17"},
	"ext-san-uri-space":              {issues: "invalid-extension:2.5.29.17"},
	"ext-san-uri-percent":            {issues: "invalid-extension:2.5.29.17"},
	"ext-keyusage-empty":             {issues: "invalid-extension:2.5.29.15"},
	"ext-keyusage-bad-unused":        {issues: "invalid-extension:2.5.29.15"},
	"ext-basic-constraints-negative": {issues: "invalid-extension:2.5.29.19"},
	"ext-not-sequence":               {issues: "invalid-extension:2.5.29.19"},
	"ext-crldp-bad":                  {issues: "invalid-extension:2.5.29.31"},
	"ext-ski-not-octet":              {issues: "invalid-extension:2.5.29.14"},
	"ext-name-constraints-bad":       {issues: "invalid-extension:2.5.29.30"},
	"serial-nonminimal":              {issues: "malformed-serial"},
	"version-4":                      {issues: "invalid-version"},
	"generalized-fraction":           {issues: "malformed-validity"},
	"utctime-no-z":                   {issues: "malformed-validity"},
	"sigalg-mismatch":                {issues: "signature-algorithm-mismatch"},
	"trailing-data-in-der":           {issues: "trailing-data"},
}

// keyExpectations are the Rule 4 key names of certificates crypto/x509
// parses; every other certificate is RSA-2048.
var keyExpectations = map[string]struct {
	name string
	bits int
}{
	"rsa-512":           {"RSA-512", 512},
	"rsa-16384":         {"RSA-16384", 16384},
	"dsa-2048":          {"DSA-2048", 2048},
	"rsa-pss-spki":      {"RSA-PSS-2048", 2048},
	"ec-p224":           {"ECDSA-P224", 224},
	"ec-p256":           {"ECDSA-P256", 256},
	"ed25519":           {"Ed25519", 256},
	"ed448":             {"Ed448", 448},
	"x25519":            {"X25519", 256},
	"x448":              {"X448", 448},
	"gost2012-256":      {"1.2.643.7.1.1.1.1", 0},
	"unknown-key-oid":   {"1.3.6.1.4.1.99999.2", 0},
	"ml-dsa-65":         {"ML-DSA-65", 0},
	"x25519-params":     {"X25519", 256},
	"x25519-short":      {"X25519", 256},
	"ed448-params":      {"Ed448", 448},
	"ml-kem-768":        {"ML-KEM-768", 0},
	"slh-dsa-sha2-128s": {"SLH-DSA-SHA2-128s", 0},
}

// acceptedKeyIssues lists the certificates crypto/x509 accepts although their
// key is damaged: it does not look inside X25519 and Ed448 keys.
var acceptedKeyIssues = map[string]string{
	"x25519-params": issueInvalidPublicKey,
	"x25519-short":  issueInvalidPublicKey,
	"ed448-params":  issueInvalidPublicKey,
}

// rsaExponents are the recorded exponents (Rule 5).
var rsaExponents = map[string]string{
	"good-rsa":                  "65537",
	"rsa-exp-1":                 "1",
	"rsa-exp-3":                 "3",
	"rsa-exp-even":              "65536",
	"rsa-exp-2p31plus1":         "2147483649",
	"rsa-exp-2p64plus1":         "18446744073709551617",
	"issue-refused-exponent":    "18446744073709551617",
	"rsa-exp-2p255plus1":        "57896044618658097711785492504343953926634992332820282019728792003956564819969",
	"rsa-exp-2p256plus1":        "115792089237316195423570985008687907853269984665640564039457584007913129639937",
	"rsa-exp-negative":          "",
	"rsa-bitstring-unused-bits": "",
	"rsa-exponent-nonminimal":   "65537",
}

func readNonconformant(t *testing.T, parts ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{nonconformantDir}, parts...)...))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

func manifestDigests(t *testing.T) map[string]string {
	t.Helper()
	var manifest map[string]string
	if err := json.Unmarshal(readNonconformant(t, "manifest.json"), &manifest); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	return manifest
}

// certificateMaterials returns the certificate materials of one file's
// report entries.
func certificateMaterials(entries []parsedEntry) []*trustMaterial {
	var found []*trustMaterial
	for _, entry := range entries {
		if entry.material.Kind == "certificate" {
			found = append(found, entry.material)
		}
	}
	return found
}

func stateOf(material *trustMaterial) string {
	switch {
	case material.Readable != nil && !*material.Readable:
		return "unreadable"
	case len(material.ParseIssues) > 0:
		return "lenient"
	}
	return "parsed"
}

// TestNonconformantCertificates reads every generated certificate, in PEM and
// in DER form, and compares state, parse issue code, key name, name and
// digest with the specification's table.
func TestNonconformantCertificates(t *testing.T) {
	manifest := manifestDigests(t)
	files, err := filepath.Glob(filepath.Join(nonconformantDir, "single", "*.crt"))
	if err != nil || len(files) != 107 {
		t.Fatalf("expected 107 PEM fixtures, got %d (%v)", len(files), err)
	}
	refused := 0
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".crt")
		t.Run(name, func(t *testing.T) {
			pemData, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			expected, isRefused := refusedCertificates[name]
			if isRefused {
				refused++
			}
			keyName, keyBits := "RSA-2048", 2048
			if key, ok := keyExpectations[name]; ok {
				keyName, keyBits = key.name, key.bits
			}
			if expected.keyName != "" || (isRefused && expected.keyBits != 0) {
				keyName, keyBits = expected.keyName, expected.keyBits
				if expected.keyName == "RSA" {
					keyBits = 0
				}
			}
			wantName := expected.name
			if wantName == "" {
				wantName = name
			}
			if name == "name-empty-subject" {
				wantName = "name-empty-subject.crt"
			}
			if name == "name-t61" {
				wantName = "t61-nameé"
			}
			if name == "lab-ca" {
				wantName = "lab-ca"
			}
			// Go accepts a NUL in a UTF8String, '*' and '&' in a
			// PrintableString and a trailing U+0000 in a BMPString.
			switch name {
			case "name-utf8-nul":
				wantName = "name-utf8-nul\x00end"
			case "name-printable-star-amp":
				wantName = "*.name-printable-star-amp&co"
			}
			wantIssues := expected.issues
			wantLenient := isRefused
			// Go reads the RSA exponent into an int. On a 32-bit build
			// (GOARCH=386, arm) it refuses 2^31 and above, so this
			// certificate is lenient there; see the README.
			if name == "rsa-exp-2p31plus1" && strconv.IntSize == 32 {
				wantLenient, wantIssues = true, "rsa-exponent-out-of-range"
			}

			// The report has parseIssues for these too, so stateOf cannot
			// tell them from a lenient certificate.
			if issue, ok := acceptedKeyIssues[name]; ok {
				wantLenient, wantIssues = true, issue
			}

			entries := parseFileMaterials(pemData, "/single/"+name+".crt", "generic", nil)
			materials := certificateMaterials(entries)
			if len(materials) != 1 {
				t.Fatalf("expected one certificate material, got %d", len(materials))
			}
			material := materials[0]
			wantState := "parsed"
			if wantLenient {
				wantState = "lenient"
			}
			if stateOf(material) != wantState {
				t.Fatalf("state %s, want %s (issues %v)", stateOf(material), wantState, material.ParseIssues)
			}
			if got := strings.Join(material.ParseIssues, ","); got != wantIssues {
				t.Fatalf("parse issues %q, want %q", got, wantIssues)
			}
			if material.KeyName != keyName || material.KeyBits != keyBits {
				t.Fatalf("key %s/%d, want %s/%d", material.KeyName, material.KeyBits, keyName, keyBits)
			}
			if material.Name != wantName {
				t.Fatalf("name %q, want %q", material.Name, wantName)
			}
			if want, ok := rsaExponents[name]; ok && material.RSAPublicExponent != want {
				t.Fatalf("rsaPublicExponent %q, want %q", material.RSAPublicExponent, want)
			}
			// certSha256 is the digest of the Certificate element as stored;
			// the manifest digests the file the generator wrote, which for
			// trailing-data-in-der has two zero bytes after the certificate.
			der, err := os.ReadFile(strings.TrimSuffix(file, ".crt") + ".der")
			if err == nil {
				if want := manifest[name]; hex.EncodeToString(digest(der)) != want {
					t.Fatalf("manifest digest does not match the DER file: %s", name)
				}
				if name == "trailing-data-in-der" {
					der = der[:len(der)-2]
				}
				if material.CertSHA256 != hex.EncodeToString(digest(der)) {
					t.Fatalf("certSha256 %s, want the digest of the stored certificate", material.CertSHA256)
				}
				// The DER file gives the same certificate; bytes after the
				// certificate in a DER file are not an issue.
				derEntries := certificateMaterials(parseFileMaterials(append([]byte{}, readNonconformant(t, "single", name+".der")...), "/single/"+name+".der", "generic", nil))
				if len(derEntries) != 1 || derEntries[0].CertSHA256 != material.CertSHA256 {
					t.Fatalf("DER form differs: %d materials", len(derEntries))
				}
				wantDER := wantIssues
				if name == "trailing-data-in-der" {
					wantDER = ""
				}
				if got := strings.Join(derEntries[0].ParseIssues, ","); got != wantDER {
					t.Fatalf("DER parse issues %q, want %q", got, wantDER)
				}
			}
		})
	}
	if refused != len(refusedCertificates) {
		t.Fatalf("%d refused expectations, %d matched a fixture", len(refusedCertificates), refused)
	}
}

func digest(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// No parse issue is "rejected" (the catch-all for a refusal the table does
// not know), and no code embeds anything but a fixed string or an OID.
func TestParseIssueCodesAreFixed(t *testing.T) {
	for name, expected := range refusedCertificates {
		if strings.Contains(expected.issues, "rejected") {
			t.Fatalf("%s maps to the catch-all", name)
		}
	}
	// The SAN URI fixtures carry text in crypto/x509's message that must not
	// reach the report.
	for _, name := range []string{"ext-san-uri-space", "ext-san-uri-percent"} {
		encoded, err := json.Marshal(certificateMaterials(parseFileMaterials(readNonconformant(t, "single", name+".crt"), "/"+name+".crt", "generic", nil)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "bad uri") || strings.Contains(string(encoded), "%zz") {
			t.Fatalf("%s: parser text reached the report: %s", name, encoded)
		}
	}
}

type containerExpectation struct {
	certs []string // certificate names, sorted
	// states maps a certificate name to "lenient" or "unreadable"; others are parsed.
	states   map[string]string
	keystore string // keystoreReadable of the keystore material, "" when none
	warnings int
}

var goodRSA = "good-rsa"

var containerExpectations = map[string]containerExpectation{
	"chain.pem":                       {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"mixed-bundle.pem":                {certs: []string{"bad@printable", "ec-brainpoolP256r1", "ec-p256", "good-rsa", "rsa-no-null"}, states: map[string]string{"bad@printable": "lenient", "ec-brainpoolP256r1": "lenient", "rsa-no-null": "lenient"}},
	"concat.der":                      {certs: []string{"good-rsa", "rsa-no-null"}, states: map[string]string{"rsa-no-null": "lenient"}},
	"bundle.p7b":                      {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"bundle-pem.p7b":                  {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"corrupt-middle.pem":              {certs: []string{"corrupt-middle.pem#2", "ec-p256", "good-rsa"}, states: map[string]string{"corrupt-middle.pem#2": "unreadable"}, warnings: 1},
	"legacy-label-refused.pem":        {certs: []string{"rsa-no-null"}, states: map[string]string{"rsa-no-null": "lenient"}},
	"trusted-good.pem":                {certs: []string{"good-rsa"}},
	"trusted-refused.pem":             {certs: []string{"rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"truststore-control.p12":          {certs: []string{"ec-p256", "good-rsa"}},
	"truststore-not-java-trusted.p12": {certs: []string{"ec-p256", "good-rsa"}},
	"truststore-nomac.p12":            {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"truststore-legacy.p12":           {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"truststore-empty-pass.p12":       {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"truststore.p12":                  {certs: []string{"good-rsa", "rsa-exp-2p64plus1"}, states: map[string]string{"rsa-exp-2p64plus1": "lenient"}},
	"truststore-brainpool.p12":        {certs: []string{"ec-brainpoolP256r1", "ec-secp256k1", "good-rsa"}, states: map[string]string{"ec-brainpoolP256r1": "lenient", "ec-secp256k1": "lenient"}},
	"truststore-keytool.p12":          {certs: []string{"ec-brainpoolP256r1", "ec-p256", "good-rsa", "rsa-exp-2p64plus1", "rsa-no-null"}, states: map[string]string{"ec-brainpoolP256r1": "lenient", "rsa-exp-2p64plus1": "lenient", "rsa-no-null": "lenient"}},
	"truststore-other-password.p12":   {keystore: "false", warnings: 1},
	"truststore.jks":                  {certs: []string{"ec-brainpoolP256r1", "ec-p256", "good-rsa", "rsa-exp-2p64plus1", "rsa-no-null"}, states: map[string]string{"ec-brainpoolP256r1": "lenient", "rsa-exp-2p64plus1": "lenient", "rsa-no-null": "lenient"}},
	"truststore.jceks":                {certs: []string{"ec-brainpoolP256r1", "ec-p256", "good-rsa", "rsa-exp-2p64plus1", "rsa-no-null"}, states: map[string]string{"ec-brainpoolP256r1": "lenient", "rsa-exp-2p64plus1": "lenient", "rsa-no-null": "lenient"}},
}

// TestNonconformantContainers reads every container fixture and compares the
// exact set of certificate names and states, the keystore material and the
// warnings.
func TestNonconformantContainers(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(nonconformantDir, "containers", "*"))
	if err != nil || len(files) != len(containerExpectations) {
		t.Fatalf("%d container fixtures, %d expectations (%v)", len(files), len(containerExpectations), err)
	}
	for _, file := range files {
		name := filepath.Base(file)
		expected, ok := containerExpectations[name]
		if !ok {
			t.Fatalf("no expectation for %s", name)
		}
		t.Run(name, func(t *testing.T) {
			warnings := &warningList{}
			entries := parseFileMaterials(readNonconformant(t, "containers", name), "/containers/"+name, "generic", warnings)
			var names []string
			states := map[string]string{}
			keystore, keystores := "", 0
			for _, entry := range entries {
				switch entry.material.Kind {
				case "certificate":
					names = append(names, entry.material.Name)
					if state := stateOf(entry.material); state != "parsed" {
						states[entry.material.Name] = state
					}
				case "keystore":
					keystores++
					for _, p := range entry.material.Properties {
						if p.Name == "cdx:crypto:keystoreReadable" {
							keystore = p.Value
						}
					}
				}
			}
			sort.Strings(names)
			if !slices.Equal(names, expected.certs) {
				t.Fatalf("certificates %q, want %q", names, expected.certs)
			}
			if len(states) != len(expected.states) {
				t.Fatalf("states %v, want %v", states, expected.states)
			}
			for certName, want := range expected.states {
				if states[certName] != want {
					t.Fatalf("states %v, want %v", states, expected.states)
				}
			}
			if keystore != expected.keystore || (expected.keystore == "") != (keystores == 0) {
				t.Fatalf("keystore material %q (%d), want %q", keystore, keystores, expected.keystore)
			}
			if len(warnings.items) != expected.warnings {
				t.Fatalf("warnings %q, want %d", warnings.items, expected.warnings)
			}
			if name == "corrupt-middle.pem" && warnings.items[0] != "certificate 2 of /containers/corrupt-middle.pem could not be read" {
				t.Fatalf("warning %q does not name the file and entry", warnings.items[0])
			}
		})
	}
}

// The trusted-certificate fixtures keep their OpenSSL trust lists.
func TestTrustedCertificateFixturesKeepTrustLists(t *testing.T) {
	good := certificateMaterials(parseFileMaterials(readNonconformant(t, "containers", "trusted-good.pem"), "/trusted-good.pem", "generic", nil))
	if len(good) != 1 || !slices.Equal(good[0].TrustAcceptedPurposes, []string{"serverAuth"}) || len(good[0].TrustRejectedPurposes) != 0 {
		t.Fatalf("trusted-good.pem: %+v", good)
	}
	refused := certificateMaterials(parseFileMaterials(readNonconformant(t, "containers", "trusted-refused.pem"), "/trusted-refused.pem", "generic", nil))
	if len(refused) != 1 || stateOf(refused[0]) != "lenient" || !slices.Equal(refused[0].TrustAcceptedPurposes, []string{"serverAuth"}) || !slices.Equal(refused[0].TrustRejectedPurposes, []string{"clientAuth"}) {
		t.Fatalf("trusted-refused.pem: %+v", refused)
	}
}

// The lenient child of a parsed issuer links to it, and the certificate of the
// issue (self-signed, no NULL parameters) is recognised as self-signed by
// verifying its signature with the key the walk read.
func TestLenientCertificatesLink(t *testing.T) {
	accumulator := newMaterialAccumulator()
	for _, name := range []string{"lab-ca", "rsa-no-null", "issue-no-null", "ec-sm2"} {
		for _, entry := range parseFileMaterials(readNonconformant(t, "single", name+".crt"), "/"+name+".crt", "generic", nil) {
			accumulator.add(entry.material, entry.location)
		}
	}
	materials := accumulator.resolve()
	if warnings := linkIssuers(materials, accumulator.certs); len(warnings) > 0 {
		t.Fatalf("link warnings %v", warnings)
	}
	byName := map[string]trustMaterial{}
	for _, material := range materials {
		byName[material.Name] = material
	}
	ca := byName["lab-ca"]
	for _, child := range []string{"rsa-no-null", "ec-sm2"} {
		if len(byName[child].Issuers) != 1 || byName[child].Issuers[0] != ca.CertSHA256 {
			t.Fatalf("%s issuers %v, want lab-ca %s", child, byName[child].Issuers, ca.CertSHA256)
		}
	}
	issue := byName["no NULL parameters"]
	if issue.SelfSigned == nil || !*issue.SelfSigned || issue.SelfSignedUnverified {
		t.Fatalf("issue certificate self-signed %v unverified %v", issue.SelfSigned, issue.SelfSignedUnverified)
	}
	if issue.Role != "root" || len(issue.Issuers) != 0 {
		t.Fatalf("issue certificate role %s issuers %v", issue.Role, issue.Issuers)
	}
}

// A lenient parent whose key cannot be built links its child by key
// identifier only.
func TestLenientParentLinksByKeyIdentifier(t *testing.T) {
	parent := &certNode{rawSubject: []byte("ca"), rawIssuer: []byte("ca"), ski: []byte{1, 2}, lenient: true}
	child := &certNode{rawSubject: []byte("leaf"), rawIssuer: []byte("ca"), aki: []byte{1, 2}, sigAlgo: x509.SHA256WithRSA}
	other := &certNode{rawSubject: []byte("leaf2"), rawIssuer: []byte("ca"), aki: []byte{9}, sigAlgo: x509.SHA256WithRSA}
	materials := []trustMaterial{{CertSHA256: "p"}, {CertSHA256: "c"}, {CertSHA256: "o"}}
	linkIssuers(materials, map[string]*certNode{"p": parent, "c": child, "o": other})
	if !slices.Equal(materials[1].IssuersUnverified, []string{"p"}) || len(materials[1].Issuers) != 0 {
		t.Fatalf("child issuers %v unverified %v", materials[1].Issuers, materials[1].IssuersUnverified)
	}
	if len(materials[2].IssuersUnverified) != 0 {
		t.Fatalf("a different key identifier must not link: %v", materials[2].IssuersUnverified)
	}
}

// A keystore with a private key and a two-certificate chain, one of them
// refused by crypto/x509, lists both certificates and is a keystore material
// with the private-key count and keystoreReadable "true". The private key is
// generated here and never leaves the test. A key entry is never decoded.
func TestPrivateKeyKeystores(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pki := buildTestPKI(t)
	lenientDER := readNonconformant(t, "single", "rsa-no-null.der")
	chain := []*x509.Certificate{{Raw: lenientDER}, pki.intermediateA}

	check := func(t *testing.T, data []byte, format string) {
		t.Helper()
		warnings := &warningList{}
		entries := parseFileMaterials(data, "/server."+strings.ToLower(format), "generic", warnings)
		var states []string
		var keystore *trustMaterial
		for _, entry := range entries {
			switch entry.material.Kind {
			case "certificate":
				states = append(states, entry.material.Name+":"+stateOf(entry.material))
			case "keystore":
				keystore = entry.material
			}
		}
		sort.Strings(states)
		if !slices.Equal(states, []string{pki.intermediateA.Subject.CommonName + ":parsed", "rsa-no-null:lenient"}) {
			t.Fatalf("certificates %v", states)
		}
		if keystore == nil || keystore.PrivateKeyEntries != 1 || keystore.Format != format {
			t.Fatalf("keystore material %+v", keystore)
		}
		readable := ""
		for _, p := range keystore.Properties {
			if p.Name == "cdx:crypto:keystoreReadable" {
				readable = p.Value
			}
		}
		if readable != "true" {
			t.Fatalf("keystoreReadable %q, want true", readable)
		}
		if len(warnings.items) != 0 {
			t.Fatalf("warnings %v", warnings.items)
		}
	}

	t.Run("PKCS12", func(t *testing.T) {
		data, err := pkcs12.Modern.Encode(key, pki.leaf, chain, "changeit")
		if err != nil {
			t.Fatal(err)
		}
		entries := parseFileMaterials(data, "/server.p12", "generic", nil)
		var names []string
		for _, entry := range entries {
			if entry.material.Kind == "certificate" {
				names = append(names, entry.material.Name)
			}
		}
		sort.Strings(names)
		if !slices.Equal(names, []string{pki.intermediateA.Subject.CommonName, pki.leaf.Subject.CommonName, "rsa-no-null"}) {
			t.Fatalf("certificates %v", names)
		}
		var keystore *trustMaterial
		for _, entry := range entries {
			if entry.material.Kind == "keystore" {
				keystore = entry.material
			}
		}
		if keystore == nil || keystore.PrivateKeyEntries != 1 || keystore.Format != "PKCS12" {
			t.Fatalf("keystore material %+v", keystore)
		}
		var readable string
		for _, p := range keystore.Properties {
			if p.Name == "cdx:crypto:keystoreReadable" {
				readable = p.Value
			}
		}
		if readable != "true" {
			t.Fatalf("keystoreReadable %q, want true", readable)
		}
	})

	t.Run("JKS", func(t *testing.T) {
		// A private-key entry: alias, date, the protected key (opaque bytes,
		// length-prefixed) and the certificate chain.
		keyBlob := binary.BigEndian.AppendUint32(nil, 16)
		keyBlob = append(keyBlob, []byte("not-a-real-key!!")...)
		body := binary.BigEndian.AppendUint32(keyBlob, 2)
		body = append(body, jksCertBody(lenientDER)...)
		body = append(body, jksCertBody(pki.intermediateA.Raw)...)
		check(t, jksStore(jksMagic, jksEntry(jksTagPrivateKey, "server", body)), "JKS")
	})
}

// A certificate-less JKS chain entry whose bytes are not a certificate makes
// the store incomplete and is counted, and the walk stopping early warns.
func TestJavaStoreWarnings(t *testing.T) {
	warnings := &warningList{}
	parseFileMaterials(jksStore(jceksMagic,
		jksEntry(jksTagTrustedCertificate, "junk", jksCertBody([]byte("not a certificate"))),
		jksEntry(jksTagSecretKey, "secret", []byte{0xac, 0xed, 0x00, 0x05})), "/store.jceks", "generic", warnings)
	want := []string{"certificate 1 of /store.jceks could not be read", "JCEKS keystore /store.jceks: the walk stopped early"}
	sort.Strings(warnings.items)
	sort.Strings(want)
	if !slices.Equal(warnings.items, want) {
		t.Fatalf("warnings %q, want %q", warnings.items, want)
	}
}

// A file with more PEM blocks than the scan limit warns that it was cut.
func TestPEMBlockLimitWarns(t *testing.T) {
	block := string(readNonconformant(t, "single", "good-rsa.crt"))
	text := strings.Repeat(block, pemScanLimit+3)
	warnings := &warningList{}
	entries := parseFileMaterials([]byte(text), "/many.pem", "generic", warnings)
	if got := len(certificateMaterials(entries)); got != pemScanLimit {
		t.Fatalf("%d certificate entries, want the scan limit %d", got, pemScanLimit)
	}
	if len(warnings.items) != 1 || !strings.Contains(warnings.items[0], "PEM block limit") {
		t.Fatalf("warnings %q", warnings.items)
	}
}

// The generated curve table is the registry snapshot, and the snapshot is
// the registry of cdxgen when a checkout is given.
func TestCurveRegistrySnapshot(t *testing.T) {
	type curve struct{ Name, Oid string }
	var snapshot struct{ Curves []curve }
	if err := json.Unmarshal(readNonconformant(t, "..", "curves-registry.json"), &snapshot); err != nil {
		t.Fatal(err)
	}
	first := map[string]string{}
	for _, c := range snapshot.Curves {
		if _, seen := first[c.Oid]; !seen {
			first[c.Oid] = c.Name
		}
	}
	if len(first) != len(registryCurves) {
		t.Fatalf("%d OIDs in the snapshot, %d in curves_gen.go (run go generate)", len(first), len(registryCurves))
	}
	for oid, name := range first {
		if registryCurves[oid].name != name {
			t.Fatalf("%s: %q in curves_gen.go, %q in the snapshot (run go generate)", oid, registryCurves[oid].name, name)
		}
	}
	path := os.Getenv("CDXGEN_CRYPTOGRAPHY_DEFS")
	if path == "" {
		t.Log("CDXGEN_CRYPTOGRAPHY_DEFS not set: not comparing the snapshot with cdxgen's data/cryptography-defs.json")
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		EllipticCurves []struct {
			Curves []struct {
				Name string
				Oid  *string
			}
		}
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	var live []curve
	for _, family := range registry.EllipticCurves {
		for _, c := range family.Curves {
			if c.Oid != nil {
				live = append(live, curve{c.Name, *c.Oid})
			}
		}
	}
	if !slices.Equal(live, snapshot.Curves) {
		t.Fatalf("testdata/curves-registry.json differs from %s: regenerate it and run go generate", path)
	}
}

// The curve names Rule 4 fixes.
func TestECCurveNames(t *testing.T) {
	cases := map[string]struct {
		name string
		bits int
	}{
		"1.2.840.10045.3.1.1":     {"ECDSA-P192", 192},
		"1.3.132.0.33":            {"ECDSA-P224", 224},
		"1.2.840.10045.3.1.7":     {"ECDSA-P256", 256},
		"1.3.132.0.34":            {"ECDSA-P384", 384},
		"1.3.132.0.35":            {"ECDSA-P521", 521},
		"1.2.156.10197.1.301":     {"SM2", 256},
		"1.3.132.0.10":            {"ECDSA-secp256k1", 256},
		"1.3.36.3.3.2.8.1.1.7":    {"ECDSA-brainpoolP256r1", 256},
		"1.3.36.3.3.2.8.1.1.13":   {"ECDSA-brainpoolP512r1", 512},
		"1.2.840.10045.3.1.2":     {"ECDSA-prime192v2", 192},
		"1.2.840.10045.3.1.4":     {"ECDSA-prime239v1", 239},
		"1.2.250.1.223.101.256.1": {"ECDSA-FRP256v1", 256},
	}
	for oid, want := range cases {
		name, bits, ok := ecCurve(oid)
		if !ok || name != want.name || bits != want.bits {
			t.Errorf("%s: %s/%d (%v), want %s/%d", oid, name, bits, ok, want.name, want.bits)
		}
	}
	if _, _, ok := ecCurve("1.2.3.4"); ok {
		t.Error("an unknown OID has no curve")
	}
}

// A private key and a CSR are not certificates, whatever their framing. A key
// is reported as a key.
func TestDERNonCertificatesAreNotClaimed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"pkcs8": pkcs8, "sec1": sec1, "csr": csr} {
		if entries := parseDERCertificates(data); len(entries) != 0 {
			t.Errorf("%s DER claimed as %d certificate entries", name, len(entries))
		}
		sniffed, err := sniffTrustMaterial(data, "test")
		if name == "csr" {
			if err == nil {
				t.Errorf("%s DER sniffed as trust material", name)
			}
		} else if err != nil || len(sniffed.certificates) != 0 || len(sniffed.privateKeys) != 1 {
			t.Errorf("%s DER: want one private key, got %+v (%v)", name, sniffed, err)
		}
	}
	// A truncated certificate is still one (unreadable) entry.
	good := readNonconformant(t, "single", "good-rsa.der")
	entries := parseDERCertificates(good[:len(good)/2])
	if len(entries) != 1 || !entries[0].unreadable {
		t.Fatalf("truncated DER certificate: %+v", entries)
	}
}

// A binary that embeds a certificate Go refuses lists it as lenient; a BEGIN
// line that is only text in the binary is not a certificate entry.
func TestEmbeddedLenientAndUnreadable(t *testing.T) {
	var binary []byte
	binary = append(binary, 0x7f, 'E', 'L', 'F')
	binary = append(binary, make([]byte, 64)...)
	binary = append(binary, readNonconformant(t, "single", "rsa-no-null.crt")...)
	binary = append(binary, []byte("-----BEGIN CERTIFICATE-----\nnot base64 !!!\n-----END CERTIFICATE-----\n")...)
	entries, limited := embeddedCertificateBlocks(binary)
	if limited || len(entries) != 1 || entries[0].cert != nil || entries[0].lenient == nil || strings.Join(entries[0].issues, ",") != "rsa-parameters-not-null" {
		t.Fatalf("embedded entries %+v (limited %v)", entries, limited)
	}
}

// Every registry curve has a field size between 100 and 600 bits, except the
// WAP WTLS curves, whose names carry no size. The 20 X9.62 binary curves
// (c2pnb163v1 ...) once read the 2 of "c2" as their size.
func TestRegistryCurveSizes(t *testing.T) {
	binaryCurves := 0
	for oid, curve := range registryCurves {
		if strings.HasPrefix(curve.name, "wap-wsg-idm-ecid-wtls") {
			if curve.bits != 0 {
				t.Errorf("%s (%s) has size %d", curve.name, oid, curve.bits)
			}
			continue
		}
		if curve.bits < 100 || curve.bits > 600 {
			t.Errorf("%s (%s) has size %d", curve.name, oid, curve.bits)
		}
		if strings.HasPrefix(curve.name, "c2") {
			binaryCurves++
		}
	}
	if binaryCurves != 20 {
		t.Errorf("%d X9.62 binary curves, want 20", binaryCurves)
	}
	if name, bits, _ := ecCurve("1.2.840.10045.3.0.1"); name != "ECDSA-c2pnb163v1" || bits != 163 {
		t.Errorf("c2pnb163v1: %s/%d", name, bits)
	}
	if registryCurves["1.2.156.10197.1.301"].bits != 256 {
		t.Errorf("SM2 table size %d", registryCurves["1.2.156.10197.1.301"].bits)
	}
}

// A certificate followed by a private key in one DER file is one certificate
// entry: the key is neither listed nor hashed.
func TestDERCertificateFollowedByPrivateKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	good := readNonconformant(t, "single", "good-rsa.der")
	for name, privateKey := range map[string][]byte{"pkcs8": pkcs8, "sec1": sec1} {
		entries := parseDERCertificates(append(append([]byte{}, good...), privateKey...))
		if len(entries) != 1 {
			t.Fatalf("%s: %d entries, want 1", name, len(entries))
		}
		keyDigest := sha256.Sum256(privateKey)
		for _, entry := range entries {
			if entry.unreadable || entry.sha256 == hex.EncodeToString(keyDigest[:]) {
				t.Errorf("%s: entry is the key: %+v", name, entry)
			}
		}
	}
}

// subjectRenderings are the subject strings Go's pkix.Name.String() gives
// (read from a parsed certificate for the first five, from the lenient
// reader for the last two, whose certificates Go refuses). cdxgen's Node
// reader has the same table in lib/inventory/certificateFixtures.poku.js: a
// subject printed differently by the two readers would give one certificate
// two names and two bom-refs.
var subjectRenderings = map[string]string{
	"name-dc-uid":             "CN=name-dc-uid,0.9.2342.19200300.100.1.1=u1,0.9.2342.19200300.100.1.25=com,0.9.2342.19200300.100.1.25=example",
	"name-utf8-nul":           "CN=name-utf8-nul\x00end",
	"name-printable-star-amp": "CN=*.name-printable-star-amp&co",
	"name-bmp-terminated":     "CN=name-bmp-terminated",
	"name-nonstring-values":   "CN=name-nonstring-values,1.3.6.1.4.1.99999.5=#020105",
	"name-bmp-surrogate":      "CN=x\ufffd",
	"name-bmp-noncharacter":   "CN=x\uffff",
}

func TestSubjectRenderingMatchesGo(t *testing.T) {
	for name, want := range subjectRenderings {
		materials := certificateMaterials(parseFileMaterials(readNonconformant(t, "single", name+".crt"), "/"+name+".crt", "generic", nil))
		if len(materials) != 1 {
			t.Fatalf("%s: %d materials", name, len(materials))
		}
		if materials[0].Subject != want {
			t.Errorf("%s: subject %q, want %q", name, materials[0].Subject, want)
		}
		// Go's own rendering agrees for the certificates it parses.
		if len(materials[0].ParseIssues) == 0 {
			parsed, err := x509.ParseCertificate(readNonconformant(t, "single", name+".der"))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if parsed.Subject.String() != want {
				t.Errorf("%s: Go prints %q, the table says %q", name, parsed.Subject.String(), want)
			}
		}
	}
}

// Many BEGIN lines that share one END at the end of a large file used to cost
// one scan to the END per BEGIN. The END markers are indexed once now.
func TestPEMScanIsLinear(t *testing.T) {
	var text bytes.Buffer
	for range 2000 {
		text.WriteString("-----BEGIN CERTIFICATE-----\n")
	}
	text.Write(bytes.Repeat([]byte("A"), 16<<20))
	text.WriteString("\n-----END CERTIFICATE-----\n")
	started := time.Now()
	var found []pemBlock
	eachPEMBlock(text.Bytes(), func(block pemBlock) { found = append(found, block) })
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("scan took %s", elapsed)
	}
	// Only the last BEGIN has no other BEGIN before the END.
	if len(found) != 1 || !bytes.HasSuffix(found[0].text, []byte("-----END CERTIFICATE-----")) {
		t.Fatalf("%d blocks", len(found))
	}

	var distinct bytes.Buffer
	for index := range 2000 {
		fmt.Fprintf(&distinct, "-----BEGIN L%d-----\n", index)
	}
	distinct.Write(bytes.Repeat([]byte("A"), 16<<20))
	started = time.Now()
	eachPEMBlock(distinct.Bytes(), func(pemBlock) { t.Error("block without END") })
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("scan of distinct labels took %s", elapsed)
	}

	mixed := "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n-----BEGIN PKCS7-----\nREVG\n-----END PKCS7-----\n-----BEGIN CERTIFICATE-----\nno end\n"
	var types []string
	eachPEMBlock([]byte(mixed), func(block pemBlock) { types = append(types, block.typ) })
	if strings.Join(types, ",") != "CERTIFICATE,PKCS7" {
		t.Errorf("blocks %v", types)
	}
}
