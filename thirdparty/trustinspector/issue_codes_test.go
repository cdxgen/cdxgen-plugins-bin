package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// The parse issue codes of certificates that are built here, one field at a
// time, from a certificate crypto/x509 accepts.

// Positions in the TBSCertificate of a version 3 certificate.
const (
	tbsVersion = iota
	tbsSerial
	tbsSignature
	tbsIssuer
	tbsValidity
	tbsSubject
	tbsSPKI
	tbsExtensions
)

var derNull = []byte{0x05, 0x00}

// caCertificateParts is baseCertificateParts for a CA certificate with every
// extension the lenient reader reads. signer signs a TBSCertificate.
func caCertificateParts(t *testing.T) (tbs [][]byte, sigAlg, sig []byte, signer *ecdsa.PrivateKey) {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "issue codes"},
		NotBefore:             time.Unix(1700000000, 0),
		NotAfter:              time.Unix(1900000000, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SubjectKeyId:          []byte{1, 2, 3, 4},
		DNSNames:              []string{"a.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	tbs, sigAlg, sig = splitCertificate(t, der)
	return tbs, sigAlg, sig, signer
}

// withTBS returns the TBSCertificate children with the one at index replaced.
func withTBS(tbs [][]byte, index int, element []byte) [][]byte {
	changed := slices.Clone(tbs)
	changed[index] = element
	return changed
}

// ecSPKI is a SubjectPublicKeyInfo for id-ecPublicKey.
func ecSPKI(unused byte, point []byte, parameters ...[]byte) []byte {
	return encodeDERElement(0x30, algorithmElement(oidECPublicKey, parameters...), encodeDERElement(0x03, []byte{unused}, point))
}

// issuesOf is the parse issues of one certificate and its entry.
func issuesOf(t *testing.T, der []byte) (string, certEntry) {
	t.Helper()
	entry, _ := newCertEntry(der, der, false)
	if entry.unreadable {
		t.Fatal("the certificate is unreadable")
	}
	return strings.Join(entry.material("test.crt", 1).ParseIssues, ","), entry
}

type testCurve struct {
	curve elliptic.Curve
	oid   string
	point []byte
}

func testCurves(t *testing.T) []testCurve {
	t.Helper()
	curves := []testCurve{
		{curve: elliptic.P224(), oid: "1.3.132.0.33"},
		{curve: elliptic.P256(), oid: "1.2.840.10045.3.1.7"},
		{curve: elliptic.P384(), oid: "1.3.132.0.34"},
		{curve: elliptic.P521(), oid: "1.3.132.0.35"},
	}
	for index := range curves {
		key, err := ecdsa.GenerateKey(curves[index].curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if curves[index].point, err = key.PublicKey.Bytes(); err != nil {
			t.Fatal(err)
		}
	}
	return curves
}

func TestECPointIssueCodes(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	for _, curve := range testCurves(t) {
		point := curve.point
		size := (len(point) - 1) / 2
		x := point[1 : 1+size]
		with := func(first byte, parts ...[]byte) []byte {
			return append([]byte{first}, slices.Concat(parts...)...)
		}
		prime := curve.curve.Params().P.FillBytes(make([]byte, size))
		offCurve := slices.Clone(point)
		offCurve[len(offCurve)-1] ^= 1
		for _, test := range []struct {
			name   string
			point  []byte
			issues string
		}{
			{"sound", point, ""},
			{"compressed 02", with(2, x), issueECCompressed},
			{"compressed 03", with(3, x), issueECCompressed},
			{"compressed, x not reduced", with(2, prime), issueECCompressed},
			{"compressed, one octet short", with(2, x[1:]), issueECInvalidPoint},
			{"compressed, one octet long", with(3, x, []byte{0}), issueECInvalidPoint},
			{"02 with both coordinates", with(2, point[1:]), issueECInvalidPoint},
			{"02 alone", []byte{2}, issueECInvalidPoint},
			{"point at infinity", []byte{0}, issueECInvalidPoint},
			{"padded infinity", make([]byte, len(point)), issueECInvalidPoint},
			{"empty", nil, issueECInvalidPoint},
			{"01 and x", with(1, x), issueECInvalidPoint},
			{"05 and x", with(5, x), issueECInvalidPoint},
			{"hybrid 06", with(6, point[1:]), issueECInvalidPoint},
			{"hybrid 07", with(7, point[1:]), issueECInvalidPoint},
			{"04 alone", []byte{4}, issueECInvalidPoint},
			{"off the curve", offCurve, issueECInvalidPoint},
			{"x not reduced", with(4, prime, point[1+size:]), issueECInvalidPoint},
			{"y not reduced", with(4, x, prime), issueECInvalidPoint},
			{"one octet short", point[:len(point)-1], issueECInvalidPoint},
			{"one octet long", with(4, point[1:], []byte{0}), issueECInvalidPoint},
		} {
			t.Run(curve.curve.Params().Name+" "+test.name, func(t *testing.T) {
				der := assembleCertificate(withTBS(tbs, tbsSPKI, ecSPKI(0, test.point, encodeOID(curve.oid))), sigAlg, sig)
				if got, _ := issuesOf(t, der); got != test.issues {
					t.Fatalf("parse issues %q, want %q", got, test.issues)
				}
				block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
				materials := certificateMaterials(parseFileMaterials(block, "/ec.crt", "generic", nil))
				if len(materials) != 1 || strings.Join(materials[0].ParseIssues, ",") != test.issues {
					t.Fatalf("the PEM form differs: %d materials", len(materials))
				}
				// Whatever the point is, unused bits come first.
				if len(test.point) == 0 {
					return
				}
				shifted := append(slices.Clone(test.point), 0)
				der = assembleCertificate(withTBS(tbs, tbsSPKI, ecSPKI(1, shifted, encodeOID(curve.oid))), sigAlg, sig)
				if got, _ := issuesOf(t, der); got != issueInvalidPublicKey {
					t.Fatalf("with unused bits: parse issues %q, want %q", got, issueInvalidPublicKey)
				}
			})
		}
	}
}

func TestECParameterIssueCodes(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	for _, curve := range testCurves(t) {
		oid := encodeOID(curve.oid)
		content := oid[2:]
		for _, test := range []struct {
			name       string
			parameters [][]byte
			issues     string
		}{
			{"named curve", [][]byte{oid}, ""},
			{"named curve and NULL", [][]byte{oid, derNull}, ""},
			{"named curve and garbage", [][]byte{oid, {0x05}}, ""},
			{"unknown curve", [][]byte{encodeOID("1.2.3.4")}, issueECUnsupportedCurve},
			{"empty ECParameters", [][]byte{encodeDERElement(0x30)}, issueECExplicit},
			{"primitive SEQUENCE", [][]byte{encodeDERElement(0x10)}, issueInvalidPublicKey},
			{"absent", nil, issueInvalidPublicKey},
			{"NULL", [][]byte{derNull}, issueInvalidPublicKey},
			{"INTEGER", [][]byte{{0x02, 0x01, 0x01}}, issueInvalidPublicKey},
			{"empty OID", [][]byte{encodeDERElement(0x06)}, issueInvalidPublicKey},
			{"non-minimal arc", [][]byte{encodeDERElement(0x06, []byte{0x80}, content)}, issueInvalidPublicKey},
			{"truncated OID", [][]byte{encodeDERElement(0x06, content, []byte{0x80})}, issueInvalidPublicKey},
			{"arc past 31 bits", [][]byte{encodeOID("1.2.4294967296")}, issueInvalidPublicKey},
		} {
			t.Run(curve.curve.Params().Name+" "+test.name, func(t *testing.T) {
				der := assembleCertificate(withTBS(tbs, tbsSPKI, ecSPKI(0, curve.point, test.parameters...)), sigAlg, sig)
				got, entry := issuesOf(t, der)
				if got != test.issues {
					t.Fatalf("parse issues %q, want %q", got, test.issues)
				}
				if name := entry.material("test.crt", 1).KeyName; test.issues == "" && name != "ECDSA-"+strings.ReplaceAll(curve.curve.Params().Name, "-", "") {
					t.Fatalf("key name %q", name)
				}
			})
		}
	}
}

// Data crypto/x509 does not read is not an issue, and it does not hide a field
// of a certificate the lenient reader reads.
func TestIgnoredTrailingData(t *testing.T) {
	tbs, sigAlg, sig, _ := caCertificateParts(t)
	curve := testCurves(t)[1]
	compressed := append([]byte{2}, curve.point[1:33]...)
	list, _, err := readTLV(tbs[tbsExtensions])
	if err != nil {
		t.Fatal(err)
	}
	for _, trailing := range []struct {
		name string
		data []byte
	}{{"an element", derNull}, {"a damaged element", []byte{0x05}}} {
		// Every Extension, and the list itself, is followed by the data.
		inner, _, _ := readTLV(list.content)
		extensions, _ := sequenceChildren(inner)
		var padded [][]byte
		for _, extension := range extensions {
			padded = append(padded, encodeDERElement(0x30, extension.content, trailing.data))
		}
		for _, shape := range []struct {
			name  string
			build func(point []byte) []byte
		}{
			{"in the AlgorithmIdentifier", func(point []byte) []byte {
				return assembleCertificate(withTBS(tbs, tbsSPKI, ecSPKI(0, point, encodeOID(curve.oid), trailing.data)), sigAlg, sig)
			}},
			{"in the SubjectPublicKeyInfo", func(point []byte) []byte {
				spki, _, _ := readTLV(ecSPKI(0, point, encodeOID(curve.oid)))
				return assembleCertificate(withTBS(tbs, tbsSPKI, encodeDERElement(0x30, spki.content, trailing.data)), sigAlg, sig)
			}},
			{"in [3]", func(point []byte) []byte {
				changed := withTBS(tbs, tbsSPKI, ecSPKI(0, point, encodeOID(curve.oid)))
				return assembleCertificate(withTBS(changed, tbsExtensions, encodeDERElement(0xa3, list.content, trailing.data)), sigAlg, sig)
			}},
			{"in every Extension", func(point []byte) []byte {
				changed := withTBS(tbs, tbsSPKI, ecSPKI(0, point, encodeOID(curve.oid)))
				return assembleCertificate(withTBS(changed, tbsExtensions, encodeDERElement(0xa3, encodeDERElement(0x30, padded...))), sigAlg, sig)
			}},
			{"after the signature", func(point []byte) []byte {
				return assembleCertificate(withTBS(tbs, tbsSPKI, ecSPKI(0, point, encodeOID(curve.oid))), sigAlg, sig, trailing.data)
			}},
		} {
			t.Run(trailing.name+" "+shape.name, func(t *testing.T) {
				issues, sound := issuesOf(t, shape.build(curve.point))
				if issues != "" || sound.cert == nil {
					t.Fatalf("sound key: %s, parse issues %q", entryState(sound), issues)
				}
				issues, lenient := issuesOf(t, shape.build(compressed))
				if issues != issueECCompressed {
					t.Fatalf("compressed key: parse issues %q, want %q", issues, issueECCompressed)
				}
				want, got := sound.material("test.crt", 1), lenient.material("test.crt", 1)
				if got.IsCA == nil || !*got.IsCA || got.SubjectKeyId != "01020304" ||
					!slices.Equal(got.KeyUsage, want.KeyUsage) || !slices.Equal(got.ExtKeyUsage, want.ExtKeyUsage) ||
					!slices.Equal(got.DNSNames, want.DNSNames) {
					t.Fatalf("the lenient certificate lost a field: isCA %v, subjectKeyId %q, keyUsage %v, extKeyUsage %v, dnsNames %v",
						got.IsCA, got.SubjectKeyId, got.KeyUsage, got.ExtKeyUsage, got.DNSNames)
				}
			})
		}
	}
}

// The first [3] counts when it follows at most one [1] and one [2], in that
// order.
func TestExtensionsPosition(t *testing.T) {
	tbs, sigAlg, sig, _ := caCertificateParts(t)
	compressed := append([]byte{2}, make([]byte, 32)...)
	tbs = withTBS(tbs, tbsSPKI, ecSPKI(0, compressed, encodeOID("1.2.840.10045.3.1.7")))
	issuerID, subjectID := []byte{0x81, 0x01, 0x00}, []byte{0x82, 0x01, 0x00}
	for _, test := range []struct {
		name   string
		before [][]byte
		read   bool
	}{
		{"alone", nil, true},
		{"[1] [2]", [][]byte{issuerID, subjectID}, true},
		{"[2] [1]", [][]byte{subjectID, issuerID}, false},
		{"[1] [1]", [][]byte{issuerID, issuerID}, false},
		{"constructed [1]", [][]byte{{0xa1, 0x02, 0x05, 0x00}}, false},
	} {
		_, entry := issuesOf(t, assembleCertificate(slices.Concat(tbs[:tbsExtensions], test.before, tbs[tbsExtensions:]), sigAlg, sig))
		if read := entry.lenient.extension(sanOID) != nil; read != test.read {
			t.Errorf("%s: extensions read %v, want %v", test.name, read, test.read)
		}
	}
}

// refusalExample is a certificate for which crypto/x509 gives the message that
// starts with prefix. A certificate whose shape the walk refuses has no code.
type refusalExample struct {
	prefix, code string
	der          []byte
}

func refusalExamples(t *testing.T) []refusalExample {
	tbs, sigAlg, sig := baseCertificateParts(t)
	fixture := func(name string) []byte { return readNonconformant(t, "single", name+".der") }
	field := func(index int, element []byte) []byte {
		return assembleCertificate(withTBS(tbs, index, element), sigAlg, sig)
	}
	spki := func(oid string, body []byte, parameters ...[]byte) []byte {
		return field(tbsSPKI, encodeDERElement(0x30, algorithmElement(oid, parameters...), encodeDERElement(0x03, []byte{0}, body)))
	}
	signature := func(content ...[]byte) []byte {
		algorithm := encodeDERElement(0x30, content...)
		return assembleCertificate(withTBS(tbs, tbsSignature, algorithm), algorithm, sig)
	}
	highTag := []byte{0x1f, 0x01, 0x00}
	return []refusalExample{
		{"x509: malformed version", issueInvalidVersion, field(tbsVersion, []byte{0xa0, 0x02, 0x02, 0x00})},
		{"x509: malformed version", issueInvalidVersion, field(tbsVersion, []byte{0xa0, 0x04, 0x02, 0x02, 0x00, 0x02})},
		{"x509: malformed version", issueInvalidVersion, field(tbsVersion, []byte{0xa0, 0x03, 0x02, 0x01, 0xff})},
		{"x509: invalid version", issueInvalidVersion, fixture("version-4")},
		{"x509: malformed serial number", issueMalformedSerial, fixture("serial-nonminimal")},
		{"x509: inner and outer signature algorithm identifiers don't match", issueSignatureMismatch, fixture("sigalg-mismatch")},
		{"x509: malformed OID", issueRejected, signature([]byte{0x06, 0x02, 0x80, 0x01})},
		{"x509: malformed parameters", issueRejected, signature(encodeOID("1.2.840.10045.4.3.2"), highTag)},
		{"x509: malformed parameters", issueRejected, spki(oidEd25519, make([]byte, 32), highTag)},
		{"x509: malformed issuer", issueInvalidNameString, field(tbsIssuer, []byte{0x10, 0x00})},
		{"x509: malformed issuer", issueInvalidNameString, field(tbsSubject, []byte{0x10, 0x00})},
		{"x509: invalid RDNSequence", issueInvalidNameString, fixture("name-printable-at")},
		{"x509: malformed validity", "", field(tbsValidity, derNull)},
		{"x509: unsupported time format", issueMalformedValidity, field(tbsValidity, encodeDERElement(0x30, derNull, derNull))},
		{"x509: malformed UTCTime", issueMalformedValidity, fixture("utctime-no-z")},
		{"x509: malformed GeneralizedTime", issueMalformedValidity, fixture("generalized-fraction")},
		{"x509: RSA key missing NULL parameters", issueRSAParametersNotNull, fixture("rsa-no-null")},
		{"x509: invalid RSA public key", issueInvalidPublicKey, spki(oidRSAEncryption, derNull, derNull)},
		{"x509: invalid RSA modulus", issueInvalidPublicKey, fixture("rsa-modulus-nonminimal")},
		{"x509: invalid RSA public exponent", issueRSAExponentRange, fixture("rsa-exp-2p64plus1")},
		{"x509: invalid RSA public exponent", issueInvalidPublicKey, fixture("rsa-exponent-nonminimal")},
		{"x509: RSA public exponent is not a positive number", issueRSAExponentSign, fixture("rsa-exp-negative")},
		{"x509: RSA modulus is not a positive number", issueRSAModulusSign, fixture("rsa-modulus-negative")},
		{"x509: malformed subjectPublicKey", issueInvalidPublicKey, field(tbsSPKI, encodeDERElement(0x30, algorithmElement(oidX25519), encodeDERElement(0x03)))},
		{"x509: Ed25519 key encoded with illegal parameters", issueInvalidPublicKey, fixture("ed25519-params")},
		{"x509: wrong Ed25519 public key size", issueInvalidPublicKey, fixture("ed25519-short")},
		{"x509: ML-DSA key encoded with illegal parameters", issueInvalidPublicKey, spki("2.16.840.1.101.3.4.3.17", make([]byte, 1312), derNull)},
		{"x509: invalid DSA public key", issueInvalidPublicKey, spki(oidDSA, derNull)},
		{"x509: invalid DSA parameters", issueInvalidPublicKey, fixture("dsa-params-absent")},
		{"x509: zero or negative DSA parameter", issueInvalidPublicKey, fixture("dsa-nonpositive-g")},
		{"x509: unsupported elliptic curve", issueECUnsupportedCurve, fixture("ec-secp256k1")},
		{"x509: invalid ECDSA parameters", issueECExplicit, fixture("ec-explicit-p256")},
		{"x509: malformed extension critical field", issueExtensionCritical, field(tbsExtensions, extensionList(
			encodeDERElement(0x30, encodeOID("2.5.29.15"), []byte{0x01, 0x01, 0x01}, []byte{0x04, 0x00})))},
		{"x509: certificate contains duplicate extension", issueDuplicateExtension + "2.5.29.19", fixture("ext-duplicate")},
		{"x509: malformed ", issueRejected, assembleCertificate(tbs, sigAlg, encodeDERElement(0x03, []byte{9}))},
		{"x509: malformed ", issueRejected, field(tbsExtensions, extensionList(encodeDERElement(0x30, []byte{0x06, 0x02, 0x80, 0x01}, []byte{0x04, 0x00})))},
		{"x509: malformed ", issueRejected, field(tbsExtensions, extensionList(encodeDERElement(0x30, encodeOID("2.5.29.15"), derNull)))},
		// The caller passes one Certificate element, so this one is not
		// refused there.
		{"x509: trailing data", "", append(assembleCertificate(tbs, sigAlg, sig), 0)},
	}
}

func extensionList(extensions ...[]byte) []byte {
	return encodeDERElement(0xa3, encodeDERElement(0x30, extensions...))
}

// Every row of refusalCodes is a message this toolchain gives, and is the row
// that message is mapped by. A Go upgrade that rewords one fails here.
func TestRefusalMessages(t *testing.T) {
	produced := map[string]bool{}
	for _, example := range refusalExamples(t) {
		_, err := x509.ParseCertificate(example.der)
		if err == nil {
			t.Errorf("%s: crypto/x509 accepts the example", example.prefix)
			continue
		}
		index := slices.IndexFunc(refusalCodes, func(row refusalCode) bool { return strings.HasPrefix(err.Error(), row.prefix) })
		if index < 0 || refusalCodes[index].prefix != example.prefix {
			t.Errorf("message %q is not mapped by the row %q", err, example.prefix)
			continue
		}
		produced[example.prefix] = true
		if example.code == "" {
			continue
		}
		if got, _ := issuesOf(t, example.der); got != example.code {
			t.Errorf("message %q: parse issues %q, want %q", err, got, example.code)
		}
	}
	for _, row := range refusalCodes {
		if !produced[row.prefix] {
			t.Errorf("no example gives the message %q", row.prefix)
		}
	}
	// The packages of the key types do not use the prefix of crypto/x509,
	// which is how classifyRefusalCodes tells their refusals apart.
	for _, name := range []string{"ec-compressed-point", "ec-point-off-curve", "ml-dsa-65-short"} {
		if _, err := x509.ParseCertificate(readNonconformant(t, "single", name+".der")); err == nil || strings.HasPrefix(err.Error(), "x509: ") {
			t.Errorf("%s: message %v", name, err)
		}
	}
}

// A certificate with two defects gets the code of the one crypto/x509 meets
// first, and the code of a key that protects nothing beside it.
func TestFirstDefectDecides(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	badName := encodeDERElement(0x30, encodeDERElement(0x31, encodeDERElement(0x30, encodeOID("2.5.4.3"), encodeDERElement(0x13, []byte("a@b")))))
	badExtension := func(oid string) []byte {
		return encodeDERElement(0x30, encodeOID(oid), encodeDERElement(0x04, derNull))
	}
	shifted := encodeDERElement(0x30, algorithmElement(oidX25519), encodeDERElement(0x03, []byte{1}, make([]byte, 33)))
	lowOrder := encodeDERElement(0x30, algorithmElement(oidX25519), encodeDERElement(0x03, []byte{0}, make([]byte, 32)))
	rsaShifted := encodeDERElement(0x30, algorithmElement(oidRSAEncryption), encodeDERElement(0x03, []byte{1}, []byte{0}))
	type change struct {
		index   int
		element []byte
	}
	for _, test := range []struct {
		name    string
		changes []change
		sig     []byte
		issues  string
	}{
		{"unused bits, version", []change{{tbsSPKI, shifted}, {tbsVersion, []byte{0xa0, 0x03, 0x02, 0x01, 0x03}}}, sig, issueInvalidVersion},
		{"unused bits, serial", []change{{tbsSPKI, shifted}, {tbsSerial, []byte{0x02, 0x02, 0x00, 0x01}}}, sig, issueMalformedSerial},
		{"unused bits, issuer", []change{{tbsSPKI, shifted}, {tbsIssuer, badName}}, sig, issueInvalidNameString},
		{"unused bits, subject", []change{{tbsSPKI, shifted}, {tbsSubject, badName}}, sig, issueInvalidNameString},
		{"unused bits, validity", []change{{tbsSPKI, shifted}, {tbsValidity, encodeDERElement(0x30, derNull, derNull)}}, sig, issueMalformedValidity},
		{"unused bits, signature algorithm", []change{{tbsSPKI, shifted}, {tbsSignature, algorithmElement("1.2.3")}}, sig, issueSignatureMismatch},
		{"unused bits, RSA parameters absent", []change{{tbsSPKI, rsaShifted}}, sig, issueInvalidPublicKey},
		{"unused bits, extension", []change{{tbsSPKI, shifted}, {tbsExtensions, extensionList(badExtension(sanOID))}}, sig, issueInvalidPublicKey},
		{"unused bits, signature", []change{{tbsSPKI, shifted}}, []byte{0x03, 0x01, 0x09}, issueInvalidPublicKey},
		{"low order, issuer", []change{{tbsSPKI, lowOrder}, {tbsIssuer, badName}}, sig, issueInvalidNameString + "," + issueLowOrderKey},
		{"low order, extension", []change{{tbsSPKI, lowOrder}, {tbsExtensions, extensionList(badExtension(sanOID))}}, sig, issueInvalidExtension + sanOID + "," + issueLowOrderKey},
		{"two extensions", []change{{tbsExtensions, extensionList(badExtension(keyUsageOID), badExtension(sanOID))}}, sig, issueInvalidExtension + keyUsageOID},
		{"extension, signature", []change{{tbsExtensions, extensionList(badExtension(sanOID))}}, []byte{0x03, 0x01, 0x09}, issueInvalidExtension + sanOID},
	} {
		changed := tbs
		for _, change := range test.changes {
			changed = withTBS(changed, change.index, change.element)
		}
		if got, _ := issuesOf(t, assembleCertificate(changed, sigAlg, test.sig)); got != test.issues {
			t.Errorf("%s: parse issues %q, want %q", test.name, got, test.issues)
		}
	}
}

// signTBS signs the TBSCertificate children with ECDSA and SHA-256.
func signTBS(t *testing.T, tbs [][]byte, sigAlg []byte, signer *ecdsa.PrivateKey) []byte {
	t.Helper()
	digest := sha256.Sum256(encodeDERElement(0x30, tbs...))
	signature, err := ecdsa.SignASN1(rand.Reader, signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return assembleCertificate(tbs, sigAlg, encodeDERElement(0x03, []byte{0}, signature))
}
