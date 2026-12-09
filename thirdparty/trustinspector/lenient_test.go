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
