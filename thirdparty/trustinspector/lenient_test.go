package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// lenientProbeCertificate builds a self-signed P-256 certificate whose
// extensions are exactly the given raw Extension elements. The template sets
// no extension fields itself, so ExtraExtensions carries the whole list and
// every malformed value lands in the report byte for byte.
func lenientProbeCertificate(t *testing.T, extensions []pkix.Extension) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "probe"},
		NotBefore:       time.Unix(1700000000, 0),
		NotAfter:        time.Unix(1900000000, 0),
		ExtraExtensions: extensions,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// probeExtension carries an extension value: the Value of a pkix.Extension
// becomes the content of the Extension element's extnValue OCTET STRING, so
// value is the inner element with its tag (a BIT STRING for keyUsage) exactly
// as stored.
func probeExtension(oid asn1.ObjectIdentifier, critical bool, value []byte) pkix.Extension {
	return pkix.Extension{Id: oid, Critical: critical, Value: value}
}

// keyUsageBits wraps keyUsage BIT STRING content into the inner element the
// extension carries.
func keyUsageBits(content ...byte) []byte {
	return encodeDERElement(0x03, content)
}

// A malformed keyUsage BIT STRING must leave the certificate readable (the
// report is still produced) while the key usage itself stays empty: an unused
// bit count above 7 and a BIT STRING without content octets are refused by
// crypto/x509, and the lenient reader refuses them too.
func TestLenientKeyUsageMalformedBitStrings(t *testing.T) {
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	for name, content := range map[string][]byte{
		"unused bits above seven": keyUsageBits(0x08, 0x80),
		"empty BIT STRING":        keyUsageBits(),
		"no bits after the count": keyUsageBits(0x00),
	} {
		t.Run(name, func(t *testing.T) {
			der := lenientProbeCertificate(t, []pkix.Extension{
				probeExtension(keyUsage, true, content),
			})
			entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
			if len(entries) != 1 || entries[0].material.Kind != "certificate" {
				t.Fatalf("expected one certificate entry, got %#v", entries)
			}
			if got := entries[0].material.KeyUsage; len(got) != 0 {
				t.Fatalf("keyUsage = %v, want none", got)
			}
			walked, _, err := walkCertificate(der)
			if err != nil {
				t.Fatalf("walk refused the certificate: %v", err)
			}
			if got := walked.keyUsage(); len(got) != 0 {
				t.Fatalf("lenient keyUsage = %v, want none", got)
			}
		})
	}
}

// A keyUsage declaring more bits than RFC 5280 names (nine) is read as far as
// the named bits: the nine named uses are reported in bit order, and the bits
// past the ninth invent no further use.
func TestLenientKeyUsageMoreBitsThanNamed(t *testing.T) {
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	// Sixteen declared bits, the first nine set and three more after them.
	der := lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(keyUsage, true, keyUsageBits(0x00, 0xff, 0xf0)),
	})
	entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 {
		t.Fatalf("expected one entry, got %d", len(entries))
	}
	if got := entries[0].material.KeyUsage; !slices.Equal(got, keyUsageBitNames) {
		t.Fatalf("keyUsage = %v, want %v", got, keyUsageBitNames)
	}
	walked, _, err := walkCertificate(der)
	if err != nil {
		t.Fatalf("walk refused the certificate: %v", err)
	}
	if got := walked.keyUsage(); !slices.Equal(got, keyUsageBitNames) {
		t.Fatalf("lenient keyUsage = %v, want %v", got, keyUsageBitNames)
	}
}

// crypto/x509 refuses a certificate with the same extension OID twice. The
// lenient reader keeps the certificate readable and reports the first
// occurrence; the two values are never merged into one list.
func TestLenientDuplicateExtensionOID(t *testing.T) {
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	der := lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(keyUsage, true, keyUsageBits(0x07, 0x80)), // digitalSignature
		probeExtension(keyUsage, true, keyUsageBits(0x02, 0x04)), // keyCertSign
	})
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("expected the strict parser to refuse the duplicate extension")
	}
	entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 || entries[0].material.Kind != "certificate" {
		t.Fatalf("expected one certificate entry, got %#v", entries)
	}
	if got := entries[0].material.KeyUsage; !slices.Equal(got, []string{"digitalSignature"}) {
		t.Fatalf("keyUsage = %v, want the first occurrence [digitalSignature]", got)
	}
}

// An ExtendedKeyUsage whose child is not an OID: crypto/x509 refuses the
// extension and the whole certificate with it, while the cdxgen JavaScript
// reader (lib/inventory/certificateParse.js) keeps the purposes whose tag is
// an OID and drops only the malformed child. The lenient reader follows the
// JavaScript behaviour: the report is still produced, the malformed child
// does not turn into a purpose name, and the valid purpose survives.
func TestLenientExtKeyUsageMalformedChild(t *testing.T) {
	extKeyUsage := asn1.ObjectIdentifier{2, 5, 29, 37}
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	purpose := encodeDERElement(0x06, []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}) // id-kp-serverAuth
	garbage := encodeDERElement(0x0c, []byte{'x'})                                            // UTF8String
	der := lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(extKeyUsage, false, encodeDERElement(0x30, purpose, garbage)),
		probeExtension(keyUsage, true, keyUsageBits(0x07, 0x80)),
	})
	entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 || entries[0].material.Kind != "certificate" {
		t.Fatalf("expected one certificate entry, got %#v", entries)
	}
	if got := entries[0].material.KeyUsage; !slices.Equal(got, []string{"digitalSignature"}) {
		t.Fatalf("keyUsage = %v, want [digitalSignature]", got)
	}
	if got := entries[0].material.ExtKeyUsage; !slices.Equal(got, []string{"serverAuth"}) {
		t.Fatalf("extKeyUsage = %v, want [serverAuth] with the garbage child skipped", got)
	}
}

// FuzzLenientParseFileMaterials feeds arbitrary bytes to the file material
// reader and, for anything shaped like a certificate, to the lenient extension
// readers directly, so inputs crypto/x509 happens to accept still reach them.
// Every input must produce a report (possibly empty) without panicking, and
// the key usage must stay within the names RFC 5280 defines.
func FuzzLenientParseFileMaterials(f *testing.F) {
	for _, name := range []string{
		"generated/demo-secp256k1.crt",
		"generated/demo-prime256v1.crt",
		"generated/demo-prime256v1-ka.crt",
		"generated/demo-leaf.crt",
		"generated/demo-bundle.pem",
		"generated/demo-bundle.p7b",
		"generated/demo-trusted-reject.pem",
		"generated/demo-truststore.jks",
		"generated/demo-truststore.p12",
		"generated/demo-negative-serial.crt",
		"generated/report-1-rootfs.json",
		"lenient-san/san-non-ascii.der",
	} {
		data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte{0x30, 0x03, 0x30, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, entry := range parseFileMaterials(data, "/fuzz/probe.crt", "generic", nil) {
			material := entry.material
			for _, name := range material.KeyUsage {
				if !slices.Contains(keyUsageBitNames, name) {
					t.Errorf("keyUsage carries %q, which RFC 5280 does not name", name)
				}
			}
			for _, name := range material.ExtKeyUsage {
				if name == "" {
					t.Error("extKeyUsage carries an empty purpose")
				}
			}
		}
		walked, _, err := walkCertificate(data)
		if err != nil {
			return
		}
		_ = walked.keyUsage()
		_ = walked.extKeyUsage()
		_, _, _ = walked.basicConstraints()
		_ = walked.dnsNames()
		_ = walked.subjectKeyID()
		_ = walked.authorityKeyID()
	})
}

// The lenient reader reads the first value of extnValue the way crypto/x509
// does and ignores what follows it. Each probe puts one trailing byte
// inside extnValue after the element, and crypto/x509 parses such a
// certificate and reads the usage (go1.27.4, asserted below), so the
// lenient reader reports that usage from the walk: a certificate whose
// usages only the lenient reader reaches keeps them.
func TestLenientReadsFirstExtnValue(t *testing.T) {
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	extKeyUsage := asn1.ObjectIdentifier{2, 5, 29, 37}
	purpose := encodeDERElement(0x06, []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}) // id-kp-serverAuth

	der := lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(keyUsage, true, append(keyUsageBits(0x07, 0x80), 0x00)),
	})
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("crypto/x509 refused the keyUsage probe: %v", err)
	}
	if parsed.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("crypto/x509 keyUsage = %d, want digitalSignature", parsed.KeyUsage)
	}
	walked, _, err := walkCertificate(der)
	if err != nil {
		t.Fatalf("walk refused the certificate: %v", err)
	}
	if got := walked.keyUsage(); !slices.Equal(got, []string{"digitalSignature"}) {
		t.Fatalf("lenient keyUsage = %v, want [digitalSignature]", got)
	}

	der = lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(extKeyUsage, false, append(encodeDERElement(0x30, purpose), 0x00)),
	})
	parsed, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("crypto/x509 refused the extKeyUsage probe: %v", err)
	}
	if len(parsed.ExtKeyUsage) != 1 || parsed.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("crypto/x509 extKeyUsage = %v, want [serverAuth]", parsed.ExtKeyUsage)
	}
	walked, _, err = walkCertificate(der)
	if err != nil {
		t.Fatalf("walk refused the certificate: %v", err)
	}
	if got := walked.extKeyUsage(); !slices.Equal(got, []string{"serverAuth"}) {
		t.Fatalf("lenient extKeyUsage = %v, want [serverAuth]", got)
	}
}

// A constructed tag on the keyUsage BIT STRING or on an extendedKeyUsage
// purpose child carries no use: crypto/x509 refuses such a certificate
// ("invalid key usage", "invalid extended key usages"; go1.27.4, asserted
// below), and the lenient reader reports no use for either while keeping
// the certificate readable. A purpose child that is not an OID is dropped
// on its own, with the purposes around it kept.
func TestLenientRefusesConstructedUsageTags(t *testing.T) {
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	extKeyUsage := asn1.ObjectIdentifier{2, 5, 29, 37}
	serverAuth := []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}

	// A constructed BIT STRING (0x23) where the keyUsage BIT STRING belongs.
	der := lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(keyUsage, true, encodeDERElement(0x23, []byte{0x07, 0x80})),
	})
	if _, err := x509.ParseCertificate(der); err == nil || !strings.Contains(err.Error(), "invalid key usage") {
		t.Fatalf("crypto/x509 on the constructed keyUsage: %v, want invalid key usage", err)
	}
	walked, _, err := walkCertificate(der)
	if err != nil {
		t.Fatalf("walk refused the certificate: %v", err)
	}
	if got := walked.keyUsage(); len(got) != 0 {
		t.Fatalf("lenient keyUsage = %v, want none for a constructed BIT STRING", got)
	}
	entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 || entries[0].material.Kind != "certificate" {
		t.Fatalf("expected one certificate entry, got %#v", entries)
	}
	if got := entries[0].material.KeyUsage; len(got) != 0 {
		t.Fatalf("report keyUsage = %v, want none for a constructed BIT STRING", got)
	}

	// A constructed purpose child (0x26) next to a well-formed one.
	der = lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(extKeyUsage, false, encodeDERElement(0x30,
			encodeDERElement(0x06, serverAuth),
			encodeDERElement(0x26, serverAuth))),
	})
	if _, err := x509.ParseCertificate(der); err == nil || !strings.Contains(err.Error(), "invalid extended key usages") {
		t.Fatalf("crypto/x509 on the constructed purpose child: %v, want invalid extended key usages", err)
	}
	walked, _, err = walkCertificate(der)
	if err != nil {
		t.Fatalf("walk refused the certificate: %v", err)
	}
	if got := walked.extKeyUsage(); !slices.Equal(got, []string{"serverAuth"}) {
		t.Fatalf("lenient extKeyUsage = %v, want [serverAuth] with the constructed child dropped", got)
	}
	entries = parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 || entries[0].material.Kind != "certificate" {
		t.Fatalf("expected one certificate entry, got %#v", entries)
	}
	if got := entries[0].material.ExtKeyUsage; !slices.Equal(got, []string{"serverAuth"}) {
		t.Fatalf("report extKeyUsage = %v, want [serverAuth] with the constructed child dropped", got)
	}
}

// The lenient basicConstraints reader agrees with crypto/x509, whose
// parseBasicConstraintsExtension (parser.go of go1.27.4) reads the SEQUENCE
// with ReadASN1, an optional leading BOOLEAN and a following INTEGER, and
// checks nothing after them, inside the SEQUENCE or after it: an INTEGER
// that is negative or past an int refuses the certificate, everything else
// that remains is ignored. Each probe below records that verdict, which the
// assertions check.
func TestLenientBasicConstraintsMatchesCryptoX509(t *testing.T) {
	basicConstraints := asn1.ObjectIdentifier{2, 5, 29, 19}
	cATrue := encodeDERElement(0x01, []byte{0xff})
	cAFalse := encodeDERElement(0x01, []byte{0x00})
	pathLenZero := encodeDERElement(0x02, []byte{0x00})
	malformedBoolean := encodeDERElement(0x01, []byte{0x00, 0x01})
	pathLenPastInt := encodeDERElement(0x02, append([]byte{0x01}, make([]byte, 8)...))
	booleanOtherOctet := encodeDERElement(0x01, []byte{0x01})
	integerEmpty := encodeDERElement(0x02)
	integerNonMinimal := encodeDERElement(0x02, []byte{0x00, 0x05})
	integerNonMinimalNegative := encodeDERElement(0x02, []byte{0xff, 0x80})
	zero := 0
	for name, spec := range map[string]struct {
		value   []byte // the basicConstraints extnValue content
		parseOK bool   // x509.ParseCertificate accepts the certificate
		isCA    bool
		pathLen *int
	}{
		// A trailing byte after the SEQUENCE: crypto/x509 parses the
		// certificate and reads IsCA true and MaxPathLen 0.
		"a trailing byte after the SEQUENCE": {
			append(encodeDERElement(0x30, cATrue, pathLenZero), 0x00),
			true, true, &zero,
		},
		// A well-formed child after the pathLen INTEGER: crypto/x509 parses
		// the certificate, reads IsCA true and MaxPathLen 0 and ignores the
		// rest of the SEQUENCE.
		"a child after the pathLen INTEGER": {
			encodeDERElement(0x30, cATrue, pathLenZero, cAFalse),
			true, true, &zero,
		},
		// The two optional fields in the reverse order: crypto/x509 parses
		// the certificate, reads no BOOLEAN (only a leading one is read),
		// MaxPathLen 0 from the INTEGER, and ignores the rest.
		"the INTEGER before the BOOLEAN": {
			encodeDERElement(0x30, pathLenZero, cATrue),
			true, false, &zero,
		},
		// A BOOLEAN whose content is two octets: crypto/x509 refuses the
		// certificate with "x509: invalid basic constraints".
		"a malformed BOOLEAN": {
			encodeDERElement(0x30, malformedBoolean, pathLenZero),
			false, false, nil,
		},
		// An INTEGER of nine octets, a value past an int: crypto/x509
		// refuses the certificate with "x509: invalid basic constraints".
		"an INTEGER past an int": {
			encodeDERElement(0x30, cATrue, pathLenPastInt),
			false, false, nil,
		},
		// A BOOLEAN whose one octet is neither 0x00 nor 0xff: crypto/x509
		// refuses the certificate with "x509: invalid basic constraints"
		// (ReadASN1Boolean of the toolchain's vendored cryptobyte accepts
		// only those two octets).
		"a BOOLEAN whose octet is neither 0x00 nor 0xff": {
			encodeDERElement(0x30, booleanOtherOctet, pathLenZero),
			false, false, nil,
		},
		// An INTEGER without content: crypto/x509 refuses the certificate
		// with "x509: invalid basic constraints" (checkASN1Integer requires
		// at least one octet).
		"an INTEGER without content": {
			encodeDERElement(0x30, cATrue, integerEmpty),
			false, false, nil,
		},
		// A non-minimal INTEGER, a leading 0x00 before an octet without the
		// high bit: crypto/x509 refuses the certificate with "x509: invalid
		// basic constraints".
		"a non-minimal INTEGER": {
			encodeDERElement(0x30, cATrue, integerNonMinimal),
			false, false, nil,
		},
		// A non-minimal negative INTEGER, a leading 0xff before an octet
		// with the high bit: crypto/x509 refuses the certificate with
		// "x509: invalid basic constraints".
		"a non-minimal negative INTEGER": {
			encodeDERElement(0x30, cATrue, integerNonMinimalNegative),
			false, false, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			der := lenientProbeCertificate(t, []pkix.Extension{
				probeExtension(basicConstraints, true, spec.value),
			})
			_, parseErr := x509.ParseCertificate(der)
			if spec.parseOK && parseErr != nil {
				t.Fatalf("crypto/x509 refused the probe: %v", parseErr)
			}
			if !spec.parseOK && (parseErr == nil || !strings.Contains(parseErr.Error(), "invalid basic constraints")) {
				t.Fatalf("crypto/x509 on the probe: %v, want invalid basic constraints", parseErr)
			}
			walked, _, err := walkCertificate(der)
			if err != nil {
				t.Fatalf("walk refused the certificate: %v", err)
			}
			isCA, pathLen, ok := walked.basicConstraints()
			if ok != spec.parseOK || isCA != spec.isCA || (pathLen == nil) != (spec.pathLen == nil) || (pathLen != nil && *pathLen != *spec.pathLen) {
				t.Fatalf("lenient basicConstraints = (isCA %v, pathLen %v, ok %v), want (isCA %v, pathLen %v, ok %v)", isCA, pathLen, ok, spec.isCA, spec.pathLen, spec.parseOK)
			}
		})
	}
}

// A CA certificate whose basicConstraints extnValue carries a trailing byte
// and that crypto/x509 refuses for an unrelated reason reports the CA fields
// the reference reads: the report builds isCA and pathLen of a refused
// certificate from the walk.
func TestLenientBasicConstraintsTrailingByteReported(t *testing.T) {
	basicConstraints := asn1.ObjectIdentifier{2, 5, 29, 19}
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	zero := 0
	der := lenientProbeCertificate(t, []pkix.Extension{
		// An unused bit count above seven, which crypto/x509 refuses the
		// whole certificate for.
		probeExtension(keyUsage, true, keyUsageBits(0x08, 0x80)),
		probeExtension(basicConstraints, true, append(encodeDERElement(0x30,
			encodeDERElement(0x01, []byte{0xff}),
			encodeDERElement(0x02, []byte{0x00})), 0x00)),
	})
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("expected crypto/x509 to refuse the certificate")
	}
	entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 || entries[0].material.Kind != "certificate" {
		t.Fatalf("expected one certificate entry, got %#v", entries)
	}
	material := entries[0].material
	if material.IsCA == nil || !*material.IsCA {
		t.Fatalf("report isCA = %v, want true", material.IsCA)
	}
	if material.PathLen == nil || *material.PathLen != zero {
		t.Fatalf("report pathLen = %v, want 0", material.PathLen)
	}
}

// A keyUsage BIT STRING whose last octet carries non-zero padding bits:
// crypto/x509 refuses the certificate with "x509: invalid key usage"
// (ReadASN1BitString of the toolchain's vendored cryptobyte requires the
// padding bits of the last octet to be zero), so the lenient reader names no
// use for one.
func TestLenientKeyUsagePaddingBitsRefused(t *testing.T) {
	keyUsage := asn1.ObjectIdentifier{2, 5, 29, 15}
	der := lenientProbeCertificate(t, []pkix.Extension{
		probeExtension(keyUsage, true, keyUsageBits(0x07, 0x81)),
	})
	if _, err := x509.ParseCertificate(der); err == nil || !strings.Contains(err.Error(), "invalid key usage") {
		t.Fatalf("crypto/x509 on the padded BIT STRING: %v, want invalid key usage", err)
	}
	walked, _, err := walkCertificate(der)
	if err != nil {
		t.Fatalf("walk refused the certificate: %v", err)
	}
	if got := walked.keyUsage(); len(got) != 0 {
		t.Fatalf("lenient keyUsage = %v, want none", got)
	}
	entries := parseFileMaterials(der, "/etc/ssl/certs/probe.crt", "generic", nil)
	if len(entries) != 1 || entries[0].material.Kind != "certificate" {
		t.Fatalf("expected one certificate entry, got %#v", entries)
	}
	if got := entries[0].material.KeyUsage; len(got) != 0 {
		t.Fatalf("report keyUsage = %v, want none", got)
	}
}
