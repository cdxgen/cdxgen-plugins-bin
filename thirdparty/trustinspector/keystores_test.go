package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestJavaTrustStoreJKS(t *testing.T) {
	store := readJavaTrustStore(fixture(t, "demo-truststore.jks"))
	certs := store.certs
	if !store.complete {
		t.Fatal("read JKS: incomplete")
	}
	// keytool -list reports 2 trustedCertEntry entries (inspector-int,
	// inspector-root); the reader must agree.
	if len(certs) != 2 {
		t.Fatalf("expected 2 trusted certificates, got %d", len(certs))
	}
	names := map[string]bool{}
	for _, cert := range certs {
		names[cert.cert.Subject.CommonName] = true
	}
	if !names["Inspector Root A"] || !names["Inspector Issuing CA"] {
		t.Fatalf("unexpected certificate subjects: %v", names)
	}
}

func TestPKCS12TrustStoreKeytool(t *testing.T) {
	certs, err := readPKCS12(fixture(t, "demo-truststore.p12"))
	if err != nil {
		t.Fatalf("read PKCS#12: %v", err)
	}
	if len(certs) != 1 || certs[0].Subject.CommonName != "Inspector Issuing CA" {
		t.Fatalf("expected the issuing CA, got %d certs", len(certs))
	}
}

// TestPKCS12TrustStoreEmptyPassword pins the empty-password retry for stores
// not written with the JDK default "changeit": "changeit" fails with
// ErrIncorrectPassword and the retry must decode the store. The store is
// encoded at test time with go-pkcs12's own encoder, the reference
// implementation of the format.
func TestPKCS12TrustStoreEmptyPassword(t *testing.T) {
	pki := buildTestPKI(t)
	data, err := pkcs12.EncodeTrustStore(rand.Reader, []*x509.Certificate{pki.intermediateA}, "")
	if err != nil {
		t.Fatalf("encode empty-password trust store: %v", err)
	}
	if _, err := pkcs12.DecodeTrustStore(data, "changeit"); err == nil {
		t.Fatal("expected changeit to fail on an empty-password store")
	}
	certs, err := readPKCS12(data)
	if err != nil {
		t.Fatalf("read with the empty-password retry: %v", err)
	}
	if len(certs) != 1 || !certs[0].Equal(pki.intermediateA) {
		t.Fatalf("expected the intermediate, got %d certs", len(certs))
	}
}

// TestPKCS12TrustStoreMACLess pins the retry for MAC-less stores, the shape
// JDK cacerts ships in since Java 9: RFC 7292 makes macData OPTIONAL, and
// go-pkcs12 rejects a non-empty password on such files with "no MAC in data"
// (not ErrIncorrectPassword), so the retry must trigger on any error.
func TestPKCS12TrustStoreMACLess(t *testing.T) {
	pki := buildTestPKI(t)
	data, err := pkcs12.EncodeTrustStore(rand.Reader, []*x509.Certificate{pki.intermediateA}, "")
	if err != nil {
		t.Fatalf("encode trust store: %v", err)
	}
	stripped, err := stripPKCS12MacData(data)
	if err != nil {
		t.Fatalf("strip macData: %v", err)
	}
	if bytes.Equal(stripped, data) {
		t.Fatal("expected the stripped DER to differ from the encoded store")
	}
	if _, err := pkcs12.DecodeTrustStore(stripped, "changeit"); err == nil {
		t.Fatal("expected changeit to fail on a MAC-less store")
	}
	certs, err := readPKCS12(stripped)
	if err != nil {
		t.Fatalf("read MAC-less store with the empty password: %v", err)
	}
	if len(certs) != 1 || !certs[0].Equal(pki.intermediateA) {
		t.Fatalf("expected the intermediate, got %d certs", len(certs))
	}
}

// readPKCS12 decodes a PKCS#12 trust store the way the sniffer does.
func readPKCS12(data []byte) ([]*x509.Certificate, error) {
	cost, ok := pkcs12Iterations(data)
	if !ok {
		return nil, errNotTrustMaterial
	}
	store := readPKCS12Store(data, cost)
	if store.err != nil {
		return nil, store.err
	}
	var certs []*x509.Certificate
	for _, entry := range store.certs {
		if entry.cert != nil {
			certs = append(certs, entry.cert)
		}
	}
	return certs, nil
}

// stripPKCS12MacData re-encodes a PFX DER with only its first two elements
// (version and authSafe), dropping the optional macData (RFC 7292 appendix).
func stripPKCS12MacData(data []byte) ([]byte, error) {
	var pfx []asn1.RawValue
	if _, err := asn1.Unmarshal(data, &pfx); err != nil {
		return nil, err
	}
	if len(pfx) < 2 {
		return nil, asn1.SyntaxError{Msg: "pfx too short"}
	}
	return asn1.Marshal(pfx[:2])
}

func TestJavaTrustStoreWrongMagicAndTruncation(t *testing.T) {
	if _, ok := javaKeystoreMagic([]byte{0xDE, 0xAD, 0xBE, 0xEF}); ok {
		t.Fatal("wrong magic must not be detected as a Java keystore")
	}
	if format, ok := javaKeystoreMagic([]byte{0xFE, 0xED, 0xFE, 0xED}); !ok || format != "JKS" {
		t.Fatalf("expected JKS magic, got %q ok=%v", format, ok)
	}
	if format, ok := javaKeystoreMagic([]byte{0xCE, 0xCE, 0xCE, 0xCE}); !ok || format != "JCEKS" {
		t.Fatalf("expected JCEKS magic, got %q ok=%v", format, ok)
	}
	// Truncated after the version.
	if readJavaTrustStore([]byte{0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02}).complete {
		t.Fatal("expected truncated keystore to error")
	}
	// Absurd entry count must be rejected, not looped on.
	absurd := []byte{0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02, 0xFF, 0xFF, 0xFF, 0xFF}
	if readJavaTrustStore(absurd).complete {
		t.Fatal("expected absurd entry count to error")
	}
	// An entry claiming a huge private-key blob must error out, not allocate.
	huge := []byte{0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF}
	if readJavaTrustStore(huge).complete {
		t.Fatal("expected implausible length to error")
	}
}

func TestSniffKeystoreByContent(t *testing.T) {
	// The JKS is detected by magic, whatever the file is named.
	sniffed, err := sniffTrustMaterial(fixture(t, "demo-truststore.jks"), "test")
	if err != nil {
		t.Fatalf("sniff JKS: %v", err)
	}
	if len(sniffed.keystores) != 1 || sniffed.keystores[0].format != "JKS" || !sniffed.keystores[0].complete {
		t.Fatalf("expected one readable JKS keystore, got %#v", sniffed.keystores)
	}
	if len(sniffed.keystores[0].certs) != 2 {
		t.Fatalf("expected 2 certs from the JKS, got %d", len(sniffed.keystores[0].certs))
	}
	sniffed, err = sniffTrustMaterial(fixture(t, "demo-truststore.p12"), "test")
	if err != nil {
		t.Fatalf("sniff PKCS#12: %v", err)
	}
	if len(sniffed.keystores) != 1 || sniffed.keystores[0].format != "PKCS12" || !sniffed.keystores[0].complete {
		t.Fatalf("expected one readable PKCS#12 keystore, got %#v", sniffed.keystores)
	}
}

// jksEntry and jksStore build JKS/JCEKS bytes in the OpenJDK layout
// (JavaKeyStore.engineStore): magic, version 2, count, then per entry a tag,
// an alias, an 8-byte date and, for a trusted certificate, the type string
// and the DER. No integrity digest is appended (the reader does not read it).
func jksEntry(tag uint32, alias string, body []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, tag)
	out = binary.BigEndian.AppendUint16(out, uint16(len(alias)))
	out = append(out, alias...)
	out = append(out, make([]byte, 8)...)
	return append(out, body...)
}

func jksCertBody(der []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, 5)
	out = append(out, "X.509"...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(der)))
	return append(out, der...)
}

func jksStore(magic uint32, entries ...[]byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, magic)
	out = binary.BigEndian.AppendUint32(out, 2)
	out = binary.BigEndian.AppendUint32(out, uint32(len(entries)))
	for _, entry := range entries {
		out = append(out, entry...)
	}
	return out
}

// A PEM block hidden in an alias does not shadow the store's real entries.
func TestJKSAliasPEMDecoy(t *testing.T) {
	pki := buildTestPKI(t)
	alias := "decoy\n" + string(pemEncodeCerts(t, pki.leaf)) + "x"
	store := jksStore(jksMagic,
		jksEntry(jksTagTrustedCertificate, alias, jksCertBody(pki.intermediateA.Raw)),
		jksEntry(jksTagTrustedCertificate, "rogue", jksCertBody(pki.rootA.Raw)))
	sniffed, err := sniffTrustMaterial(store, "test")
	if err != nil || len(sniffed.certificates) != 0 || len(sniffed.keystores) != 1 {
		t.Fatalf("sniff = %+v (%v)", sniffed, err)
	}
	if ks := sniffed.keystores[0]; !ks.complete || len(ks.certs) != 2 {
		t.Fatalf("keystore = %d certs, complete %v", len(ks.certs), ks.complete)
	}
}

// A trusted entry that is not a certificate at all is listed as an
// unreadable entry without losing the others, and a JCEKS secret-key entry (a
// serialized SealedObject that cannot be framed) stops the walk but keeps what
// was read; both mark the store partial.
func TestJavaTrustStorePartialReads(t *testing.T) {
	pki := buildTestPKI(t)
	bad := jksStore(jksMagic,
		jksEntry(jksTagTrustedCertificate, "garbage", jksCertBody([]byte("not a certificate"))),
		jksEntry(jksTagTrustedCertificate, "root", jksCertBody(pki.rootA.Raw)))
	if store := readJavaTrustStore(bad); store.complete || len(store.certs) != 2 || !store.certs[0].unreadable || store.certs[1].unreadable {
		t.Fatalf("unreadable entry: %d certs, complete %v", len(store.certs), store.complete)
	}
	sealed := jksStore(jceksMagic,
		jksEntry(jksTagTrustedCertificate, "root", jksCertBody(pki.rootA.Raw)),
		jksEntry(jksTagSecretKey, "secret", []byte{0xac, 0xed, 0x00, 0x05, 0x73, 0x72}))
	accumulator := newMaterialAccumulator()
	for _, entry := range parseFileMaterials(sealed, "/usr/lib/jvm/x/lib/security/store.jceks", "java-truststore", nil) {
		accumulator.add(entry.material, entry.location)
	}
	var certs int
	readable := ""
	for _, material := range accumulator.resolve() {
		switch material.Kind {
		case "certificate":
			certs++
		case "keystore":
			for _, p := range material.Properties {
				if p.Name == "cdx:crypto:keystoreReadable" {
					readable = p.Value
				}
			}
		}
	}
	if certs != 1 || readable != "partial" {
		t.Fatalf("JCEKS with a secret key: %d certs, keystoreReadable %q", certs, readable)
	}
}

// A PKCS#12 file declaring an absurd key-derivation iteration count is not
// decoded, so a 1 KiB file cannot stall the scan. The store is a real
// go-pkcs12 encoding whose MAC iteration count is rewritten by the test.
func TestPKCS12IterationCountIsBounded(t *testing.T) {
	pki := buildTestPKI(t)
	data, err := pkcs12.EncodeTrustStore(rand.Reader, []*x509.Certificate{pki.rootA}, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	var pfx []asn1.RawValue
	if _, err := asn1.Unmarshal(data, &pfx); err != nil || len(pfx) != 3 {
		t.Fatalf("pfx: %v", err)
	}
	var macData struct {
		Mac        asn1.RawValue
		MacSalt    []byte
		Iterations int `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(pfx[2].FullBytes, &macData); err != nil {
		t.Fatal(err)
	}
	macData.Iterations = 1 << 30
	if pfx[2].FullBytes, err = asn1.Marshal(macData); err != nil {
		t.Fatal(err)
	}
	bomb, err := asn1.Marshal(pfx)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sniffed, err := sniffTrustMaterial(bomb, "test")
	if err != nil || len(sniffed.keystores) != 1 || sniffed.keystores[0].complete || len(sniffed.keystores[0].certs) != 0 {
		t.Fatalf("sniff = %+v (%v)", sniffed, err)
	}
	if len(sniffed.notes) != 1 || !strings.Contains(sniffed.notes[0], "over the iteration limit") {
		t.Fatalf("expected a note about the iteration limit, got %q", sniffed.notes)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("bounded check took %v", elapsed)
	}
}

// A private-key entry is paired with the first certificate of its chain, by
// the digest that certificate's material carries, and the alias is cut as a
// PKCS#12 friendlyName is.
func TestJKSKeyPairings(t *testing.T) {
	leaf, root := certificateDER(t, "demo-leaf.crt"), certificateDER(t, "demo-root.crt")
	keyBody := func(chain ...[]byte) []byte {
		out := binary.BigEndian.AppendUint32(nil, 4)
		out = append(out, "key!"...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(chain)))
		for _, der := range chain {
			out = append(out, jksCertBody(der)...)
		}
		return out
	}
	long := strings.Repeat("a", 200)
	// Bytes after the certificate are not part of its digest.
	store := jksStore(jksMagic,
		jksEntry(jksTagPrivateKey, "server", keyBody(append(slices.Clone(leaf), 0, 0), root)),
		jksEntry(jksTagPrivateKey, long, keyBody()))
	entries := parseFileMaterials(store, "/s.jks", "generic", &warningList{})
	var pairings []keystoreKeyPair
	certificates := map[string]bool{}
	for _, entry := range entries {
		switch entry.material.Kind {
		case "keystore":
			pairings = entry.material.KeyPairings
		case "certificate":
			certificates[entry.material.CertSHA256] = true
		}
	}
	want := []keystoreKeyPair{{Alias: "server", CertSHA256: sha256SumHex(leaf)}, {Alias: long[:128]}}
	if !slices.Equal(pairings, want) || !certificates[sha256SumHex(leaf)] {
		t.Fatalf("pairings %+v", pairings)
	}
}

// Stores the Node reader lists and that hold no certificate: an empty one, one
// with a damaged header, and a PFX with BER lengths.
func TestKeystoresWithoutCertificates(t *testing.T) {
	berPFX := []byte{0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0, 0, 0, 0}
	for _, c := range []struct {
		name, format, readable string
		data                   []byte
	}{
		{"empty.jks", "JKS", "true", jksStore(jksMagic)},
		{"damaged.jks", "JKS", "false", []byte{0xfe, 0xed, 0x00}},
		{"cacerts", "JCEKS", "false", []byte{0xce, 0xce}},
		{"ber.p12", "PKCS12", "false", berPFX},
	} {
		entries := parseFileMaterials(c.data, "/x/"+c.name, "generic", &warningList{})
		if len(entries) != 1 || entries[0].material.Kind != "keystore" || entries[0].material.Format != c.format ||
			!hasProperty(entries[0].material.Properties, "cdx:crypto:keystoreReadable", c.readable) {
			t.Errorf("%s: %+v", c.name, entries)
		}
	}
	// The two-byte prefix of another file is not a keystore.
	if entries := parseFileMaterials([]byte{0xfe, 0xed, 0xfa, 0xce}, "/usr/bin/macho", "generic", nil); len(entries) != 0 {
		t.Errorf("a Mach-O magic was taken for a keystore: %+v", entries)
	}
}
