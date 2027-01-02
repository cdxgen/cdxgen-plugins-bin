package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
)

// p11KitCertificate returns a p11-kit object that holds a certificate and the
// given attribute lines.
func p11KitCertificate(certificate []byte, attributes string) string {
	return p11KitHeader + "\nlabel: \"a CA\"\n" + attributes + "\n" + string(certificate) + "\n"
}

// p11KitExtension returns an extension object for the key of a certificate.
func p11KitExtension(t testing.TB, certificate []byte, oid string, value []byte) string {
	t.Helper()
	block, _ := pem.Decode(certificate)
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var quoted strings.Builder
	for _, octet := range value {
		fmt.Fprintf(&quoted, "%%%02x", octet)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: parsed.RawSubjectPublicKeyInfo})
	return fmt.Sprintf("%s\nclass: x-certificate-extension\nobject-id: %s\nvalue: \"%s\"\n%s\n", p11KitHeader, oid, quoted.String(), key)
}

// The purposes serverAuth and codeSigning as a SEQUENCE OF object identifiers.
var (
	serverAuthList  = []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}
	codeSigningList = []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03}
)

// TestP11KitTrust pins the labels of a certificate for every place and every
// trust attribute, as "trust list" of p11-kit 0.26 answers for the same files:
// ca-store where it says anchor, ca-distrusted where it says distrusted, and
// neither where it lists no trust or leaves the certificate out.
func TestP11KitTrust(t *testing.T) {
	const store, distrusted, neither = "ca-store/ca-store", "ca-distrusted/ca-blocklist", "generic/ca-deselected"
	certificate := fixture(t, "demo-root.crt")
	for _, source := range trustSources {
		for _, row := range []struct{ name, attributes, root, anchors, blocklist string }{
			{"trusted", "trusted: true", store, store, distrusted},
			{"distrusted", "x-distrusted: true", distrusted, distrusted, distrusted},
			{"both", "trusted: true\nx-distrusted: true", distrusted, distrusted, distrusted},
			{"neither", "trusted: false", neither, store, distrusted},
			{"plain", "", neither, store, distrusted},
		} {
			for dir, want := range map[string]string{"": row.root, "anchors/": row.anchors, "blocklist/": row.blocklist, "blacklist/": row.blocklist} {
				data, rel := []byte(p11KitCertificate(certificate, row.attributes)), source+"/"+dir+row.name+".p11-kit"
				if row.name == "plain" {
					data, rel = certificate, source+"/"+dir+"plain.pem"
				}
				root := t.TempDir()
				writeFileRel(t, root, rel, data)
				materials, _ := scanAll(t, root, scanOptions{})
				if len(materials) != 1 {
					t.Errorf("%s: %d materials, want 1", rel, len(materials))
					continue
				}
				if got := materials[0].TrustDomain + "/" + materials[0].SourceType; got != want {
					t.Errorf("%s: %s, want %s", rel, got, want)
				}
			}
		}
	}
}

// TestP11KitFile reads a file with several objects.
func TestP11KitFile(t *testing.T) {
	root, leaf := fixture(t, "demo-root.crt"), fixture(t, "demo-secp256k1.crt")
	file := "# a comment\n" + p11KitCertificate(root, "trusted: true\nnss-mozilla-ca-policy: true") +
		p11KitExtension(t, root, oidExtKeyUsage, serverAuthList) +
		p11KitExtension(t, root, oidOpenSSLReject, codeSigningList) +
		p11KitExtension(t, root, "2.5.29.15", serverAuthList) +
		p11KitHeader + "\nclass: nss-builtin-root-list\nlabel: \"Trust Anchor Roots\"\n\n" +
		p11KitCertificate(leaf, "x-distrusted: true")
	entries, limited := parseP11Kit([]byte(file))
	if len(entries) != 2 || limited {
		t.Fatalf("%d certificates, limited %t", len(entries), limited)
	}
	if entries[0].trust != trustAnchor || entries[1].trust != trustDistrusted {
		t.Errorf("trust %d and %d", entries[0].trust, entries[1].trust)
	}
	if !slices.Equal(entries[0].trustAcceptedPurposes, []string{"serverAuth"}) || !slices.Equal(entries[0].trustRejectedPurposes, []string{"codeSigning"}) {
		t.Errorf("purposes: accepted %v, rejected %v", entries[0].trustAcceptedPurposes, entries[0].trustRejectedPurposes)
	}
	if len(entries[1].trustAcceptedPurposes)+len(entries[1].trustRejectedPurposes) != 0 {
		t.Error("the purposes of one key were given to another")
	}

	// The certificate can be the quoted value of its object.
	block, _ := pem.Decode(root)
	quoted := p11KitHeader + "\nclass: certificate\ntrusted: true\nvalue: \""
	for _, octet := range block.Bytes {
		quoted += fmt.Sprintf("%%%02X", octet)
	}
	if entries, _ := parseP11Kit([]byte(quoted + "\"\n")); len(entries) != 1 || entries[0].cert == nil || entries[0].trust != trustAnchor {
		t.Errorf("quoted value: %+v", entries)
	}
	if entries, _ := parseP11Kit([]byte(quoted + "%4\"\n")); len(entries) != 0 {
		t.Error("a broken escape gave a certificate")
	}

	many := strings.Repeat(p11KitHeader+"\n", maxP11KitObjects+1)
	if _, limited := parseP11Kit([]byte(many)); !limited {
		t.Error("the object limit was not reached")
	}
}

// TestDistrustWins: a certificate that one place distrusts is reported as
// distrusted although a CA store holds it too, and accepts no purpose.
func TestDistrustWins(t *testing.T) {
	certificate := fixture(t, "demo-root.crt")
	root := t.TempDir()
	writeFileRel(t, root, "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", certificate)
	writeFileRel(t, root, "usr/share/pki/ca-trust-source/ca-bundle.trust.p11-kit", []byte(p11KitCertificate(certificate, "trusted: true")+p11KitExtension(t, certificate, oidExtKeyUsage, serverAuthList)))
	scan := func() trustMaterial {
		materials, _ := scanAll(t, root, scanOptions{})
		if len(materials) != 1 {
			t.Fatalf("%d materials, want 1", len(materials))
		}
		return materials[0]
	}
	if got := scan(); got.TrustDomain != "ca-store" || got.Path != "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" || !slices.Equal(got.TrustAcceptedPurposes, []string{"serverAuth"}) {
		t.Errorf("before: %s %s %v", got.TrustDomain, got.Path, got.TrustAcceptedPurposes)
	}
	writeFileRel(t, root, "etc/pki/ca-trust/source/blocklist/bad.pem", certificate)
	got := scan()
	if got.TrustDomain != "ca-distrusted" || got.SourceType != "ca-blocklist" || got.Path != "/etc/pki/ca-trust/source/blocklist/bad.pem" || len(got.TrustAcceptedPurposes) != 0 {
		t.Errorf("after: %s %s %s %v", got.TrustDomain, got.SourceType, got.Path, got.TrustAcceptedPurposes)
	}
	if len(got.Paths) != 3 || !slices.Equal(got.SourceTypes, []string{"ca-blocklist", "ca-store"}) {
		t.Errorf("paths %v, sourceTypes %v", got.Paths, got.SourceTypes)
	}
}

// TestStorePathIsPreferred: the CA store names a certificate that another
// file with a smaller path holds too.
func TestStorePathIsPreferred(t *testing.T) {
	certificate := fixture(t, "demo-root.crt")
	for _, store := range []string{"etc/ca-certificates/extracted/tls-ca-bundle.pem", "etc/pki/tls/certs/ca-bundle.crt"} {
		root := t.TempDir()
		writeFileRel(t, root, "etc/a/ca.pem", certificate)
		writeFileRel(t, root, store, certificate)
		materials, _ := scanAll(t, root, scanOptions{})
		if len(materials) != 1 || materials[0].Path != "/"+store || materials[0].TrustDomain != "ca-store" || materials[0].SourceType != "ca-store" {
			t.Errorf("%s: %+v", store, materials)
		}
	}
}

// TestTrustedCertificateTrust reads the trust an OpenSSL trusted certificate
// states in its trust and reject lists.
func TestTrustedCertificateTrust(t *testing.T) {
	block, _ := pem.Decode(fixture(t, "demo-root.crt"))
	all := []byte{0x30, 0x28}
	for _, purpose := range []byte{1, 2, 3, 4} {
		all = append(all, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, purpose)
	}
	rejectAll := append([]byte{0xa0}, all[1:]...)
	wrap := func(parts ...[]byte) []byte {
		content := slices.Concat(parts...)
		return append([]byte{0x30, byte(len(content))}, content...)
	}
	for name, row := range map[string]struct {
		aux  []byte
		want certTrust
	}{
		"no lists":           {wrap(), trustUnstated},
		"one purpose":        {wrap(serverAuthList), trustUnstated},
		"empty trust list":   {wrap([]byte{0x30, 0x00}), trustNeither},
		"all rejected":       {wrap(rejectAll), trustDistrusted},
		"empty and rejected": {wrap([]byte{0x30, 0x00}, rejectAll), trustDistrusted},
		"one rejected":       {wrap(append([]byte{0xa0}, serverAuthList[1:]...)), trustUnstated},
	} {
		text := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(slices.Clone(block.Bytes), row.aux...)})
		sniffed, err := sniffTrustMaterial(text, "a.crt")
		if err != nil || len(sniffed.certificates) != 1 {
			t.Fatalf("%s: %v", name, err)
		}
		if got := sniffed.certificates[0].trust; got != row.want {
			t.Errorf("%s: trust %d, want %d", name, got, row.want)
		}
	}
}

// TestPurposesFromEveryFile: the trust purposes of a certificate do not depend
// on which of its files is read first.
func TestPurposesFromEveryFile(t *testing.T) {
	plain := fixture(t, "demo-root.crt")
	block, _ := pem.Decode(plain)
	aux := append([]byte{0x30, byte(len(serverAuthList))}, serverAuthList...)
	trusted := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(slices.Clone(block.Bytes), aux...)})
	for _, names := range [][2]string{{"a.pem", "b.pem"}, {"b.pem", "a.pem"}} {
		root := t.TempDir()
		writeFileRel(t, root, "etc/ssl/certs/"+names[0], plain)
		writeFileRel(t, root, "etc/ssl/certs/"+names[1], trusted)
		materials, _ := scanAll(t, root, scanOptions{})
		if len(materials) != 1 || !slices.Equal(materials[0].TrustAcceptedPurposes, []string{"serverAuth"}) {
			t.Errorf("trusted certificate in %s: %+v", names[1], materials)
		}
	}
}

func FuzzP11Kit(f *testing.F) {
	certificate := fixture(f, "demo-root.crt")
	f.Add([]byte(p11KitCertificate(certificate, "trusted: true") + p11KitExtension(f, certificate, oidOpenSSLReject, codeSigningList)))
	f.Add([]byte(p11KitHeader + "\nclass: certificate\nvalue: \"%30%00\"\nx-distrusted: true\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, file := range [][]byte{data, []byte(p11KitHeader + "\n" + string(data))} {
			entries, _ := parseP11Kit(file)
			for _, entry := range entries {
				if entry.trust == trustUnstated {
					t.Error("a p11-kit certificate without a trust statement")
				}
			}
			parseFileMaterials(file, "/usr/share/pki/trust/a.p11-kit", "ca-store", nil)
		}
	})
}

// sameKeyCertificates returns certificates that differ, but have one key.
func sameKeyCertificates(t *testing.T, count int) [][]byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificates := make([][]byte, count)
	for i := range certificates {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1))}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certificates[i] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return certificates
}

// The purposes of all extensions for a key were collected without a limit, and
// every certificate with the key got a copy of its own.
func TestP11KitPurposesAreLimitedAndShared(t *testing.T) {
	certificates := sameKeyCertificates(t, 3)
	// Each extension has 50 purposes, 1.2.<number>.
	extension := func(first int) string {
		list := []byte{0x30, 0x81, 50 * 5}
		for i := first; i < first+50; i++ {
			list = append(list, 0x06, 0x03, 0x2a, byte(0x80|i>>7), byte(i&0x7f))
		}
		return p11KitExtension(t, certificates[0], oidExtKeyUsage, list)
	}
	var file strings.Builder
	for first := 200; first < 1200; first += 50 {
		file.WriteString(extension(first))
	}
	for _, certificate := range certificates {
		file.WriteString(p11KitCertificate(certificate, "trusted: true"))
	}
	entries, _ := parseP11Kit([]byte(file.String()))
	if len(entries) != len(certificates) {
		t.Fatalf("%d certificates", len(entries))
	}
	for _, entry := range entries {
		if got := entry.trustAcceptedPurposes; len(got) != maxTrustPurposes+1 || &got[0] != &entries[0].trustAcceptedPurposes[0] {
			t.Errorf("%d purposes, or a copy of them", len(got))
		}
	}

	// A file that is read earlier or later does not change which ones stay.
	var want []string
	for _, name := range []string{"a", "z"} {
		root := t.TempDir()
		writeFileRel(t, root, "etc/pki/ca-trust/source/m.p11-kit", []byte(file.String()))
		writeFileRel(t, root, "etc/pki/ca-trust/source/"+name+".p11-kit",
			[]byte(extension(150)+p11KitCertificate(certificates[0], "trusted: true")))
		materials, warnings := scanAll(t, root, scanOptions{})
		if len(materials) != len(certificates) || len(warnings) == 0 || !strings.Contains(warnings[0], "trust purpose limit (100) reached") {
			t.Fatalf("%d materials, warnings %q", len(materials), warnings)
		}
		index := slices.IndexFunc(materials, func(material trustMaterial) bool { return len(material.Paths) == 2 })
		got := materials[index].TrustAcceptedPurposes
		if want == nil {
			want = got
		}
		if len(got) != maxTrustPurposes || !slices.Equal(got, want) {
			t.Errorf("%d purposes: %q", len(got), got)
		}
	}
}

func TestWarningLinesForPrograms(t *testing.T) {
	var output strings.Builder
	writeWarningLines(&output, []string{"file over 16 MiB skipped: /a\nb"})
	if got, want := output.String(), `cdxgen-warning: trust-materials-incomplete {"message":"file over 16 MiB skipped: /a\nb"}`+"\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
