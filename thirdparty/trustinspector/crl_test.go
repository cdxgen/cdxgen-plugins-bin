package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"
)

// revocationList returns a CRL of this test's own CA: a version 2 one, and the
// same list re-assembled as version 1 (no version, no extensions) and with BER
// indefinite lengths.
func revocationLists(t *testing.T) (v2, v1, ber []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crl ca"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	v2, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
	}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	outer, _, err := readTLV(v2)
	if err != nil {
		t.Fatal(err)
	}
	parts, _ := sequenceChildren(outer)
	tbs, _ := sequenceChildren(parts[0])
	// version, signature, issuer, thisUpdate
	v1TBS := encodeDERElement(0x30, tbs[1].full, tbs[2].full, tbs[3].full)
	v1 = encodeDERElement(0x30, v1TBS, parts[1].full, parts[2].full)
	ber = slices.Concat([]byte{0x30, 0x80, 0x30, 0x80}, tbs[0].full, tbs[1].full, tbs[2].full, tbs[3].full,
		[]byte{0, 0}, parts[1].full, parts[2].full, []byte{0, 0})
	return v2, v1, ber
}

func TestRevocationListIsNotACertificate(t *testing.T) {
	v2, v1, ber := revocationLists(t)
	leaf := certificateDER(t, "demo-leaf.crt")
	for name, list := range map[string][]byte{"v2": v2, "v1": v1, "BER": ber} {
		for variant, data := range map[string][]byte{"whole": list, "truncated": list[:len(list)-20], "half": list[:len(list)/2]} {
			if !looksLikeRevocationList(data) || looksLikeCertificatePrefix(data) {
				t.Errorf("%s %s: not told apart from a certificate", name, variant)
			}
			warnings := &warningList{}
			if entries := parseFileMaterials(slices.Clone(data), "/x.crl", "generic", warnings); len(entries) != 0 || len(warnings.items) != 0 {
				t.Errorf("%s %s: %d materials, warnings %v", name, variant, len(entries), warnings.items)
			}
		}
		// Certificates around the list are still read.
		entries := parseDERCertificates(slices.Concat(leaf, list, leaf))
		if len(entries) != 2 || entries[0].unreadable || entries[1].unreadable {
			t.Errorf("%s between certificates: %+v", name, entries)
		}
		entries = parseDERCertificates(slices.Concat(list, leaf))
		if len(entries) != 1 || entries[0].unreadable {
			t.Errorf("%s before a certificate: %+v", name, entries)
		}
	}
	// A damaged certificate is still one.
	for name, data := range map[string][]byte{"truncated": leaf[:len(leaf)/2], "head only": leaf[:40]} {
		if looksLikeRevocationList(data) {
			t.Errorf("%s certificate taken for a CRL", name)
		}
		if entries := parseDERCertificates(data); len(entries) != 1 || !entries[0].unreadable {
			t.Errorf("%s certificate: %+v", name, entries)
		}
	}
	// The PEM block and the PKCS#7 forms of a CRL hold no certificate.
	pemList := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: v2})
	if entries := parseFileMaterials(pemList, "/x.pem", "generic", nil); len(entries) != 0 {
		t.Errorf("PEM CRL: %+v", entries)
	}
	signedData := encodeDERElement(0x30, []byte{2, 1, 1}, []byte{0x31, 0}, algorithmElement(oidData),
		encodeDERElement(0xa1, v2), []byte{0x31, 0})
	p7 := encodeDERElement(0x30, encodeOID(oidSignedData), encodeDERElement(0xa0, signedData))
	if entries := parseFileMaterials(p7, "/x.p7b", "generic", nil); len(entries) != 0 {
		t.Errorf("PKCS#7 with a CRL: %+v", entries)
	}
}
