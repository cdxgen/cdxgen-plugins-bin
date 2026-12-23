package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func certificateDER(t *testing.T, name string) []byte {
	t.Helper()
	block, _ := pem.Decode(fixture(t, name))
	if block == nil {
		t.Fatalf("%s is not PEM", name)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatal(err)
	}
	return block.Bytes
}

func scanAll(t *testing.T, root string, options scanOptions) ([]trustMaterial, []string) {
	t.Helper()
	materials, warnings, err := scanRootfsTrustMaterials(root, options)
	if err != nil {
		t.Fatal(err)
	}
	return materials, warnings
}

// sourceTypesByPath maps every certificate path to its material sourceTypes.
func sourceTypesByPath(materials []trustMaterial) map[string]string {
	found := map[string]string{}
	for _, material := range materials {
		if material.Kind != "certificate" {
			continue
		}
		for _, path := range material.Paths {
			found[path] = strings.Join(material.SourceTypes, ",")
		}
	}
	return found
}

// The sweep reads certificates anywhere in the tree, and names each file as
// cdxgen's reader does.
func TestSweepReadsTheWholeTree(t *testing.T) {
	leaf := fixture(t, "demo-leaf.crt")
	der := certificateDER(t, "demo-leaf.crt")
	preamble := append([]byte("Bag Attributes\n    friendlyName: x\n"), leaf...)
	crlf := []byte(strings.ReplaceAll(string(leaf), "\n", "\r\n"))
	cases := []struct {
		path, sourceType string
		data             []byte
	}{
		{"etc/tls/server.crt", "generic", leaf},
		{"etc/postgresql/ssl/SERVER.PEM", "generic", preamble},
		{"usr/local/app/certs/leaf", "generic", der},
		{"srv/app/bundle", "generic", append([]byte("\xef\xbb\xbf\n"), crlf...)},
		{"run/secrets/app/tls.crt", "generic", crlf},
		{"app/proc/a.pem", "generic", leaf},
		{"etc/nginx/ssl/noextension", "server-config", leaf},
		{"etc/kubernetes/pki/noextension", "server-config", leaf},
		{"app/etc/nginx/x.pem", "server-config", leaf},
		{"etc/letsencrypt/renewal/leaf", "server-config", leaf},
		{"app/site-packages/certifi/roots.pem", "language-bundle", leaf},
		{"app/rootfs/etc/ssl/certs/x.pem", "ca-store", leaf},
		{"app/my-cacerts.pem", "java-truststore", leaf},
		// Files a filtering table row refuses.
		{"usr/lib/app/server.pem", "generic", leaf},
		{"opt/app/conf/tls", "generic", leaf},
		{"etc/pki/java/readme.crt", "generic", leaf},
		{strings.Repeat("d/", 40) + "deep.crt", "generic", leaf},
		// The table keeps priority.
		{"etc/nginx/fullchain.pem", "server-config", leaf},
	}
	root := t.TempDir()
	for _, c := range cases {
		writeFileRel(t, root, c.path, c.data)
	}
	// The kernel's file systems are left out.
	writeFileRel(t, root, "proc/1/a.pem", leaf)
	writeFileRel(t, root, "sys/kernel/a.pem", leaf)
	// Not selected: no certificate name and nothing in the head.
	writeFileRel(t, root, "usr/share/doc/notes.txt", append([]byte(strings.Repeat("x", 100)+"\n"), leaf...))
	// Selected by name, dropped because it only talks about PEM blocks.
	writeFileRel(t, root, "usr/share/doc/howto.pem", []byte("Put `-----BEGIN CERTIFICATE-----` first and `-----END CERTIFICATE-----` last.\n"))
	writeFileRel(t, root, "srv/empty.pem", nil)

	materials, warnings := scanAll(t, root, scanOptions{})
	if len(warnings) != 0 {
		t.Errorf("warnings %v", warnings)
	}
	found := sourceTypesByPath(materials)
	if len(materials) != 1 {
		t.Errorf("want one certificate material, got %d", len(materials))
	}
	for _, c := range cases {
		// One certificate, so its sourceTypes are the union over all paths.
		if _, ok := found["/"+c.path]; !ok {
			t.Errorf("%s not listed", c.path)
		}
		delete(found, "/"+c.path)
		if got := sweepSourceType(c.path); c.path != "etc/nginx/fullchain.pem" && got != c.sourceType {
			t.Errorf("%s: sourceType %s, want %s", c.path, got, c.sourceType)
		}
	}
	if len(found) != 0 {
		t.Errorf("unexpected paths %v", found)
	}
}

func TestSweepBounds(t *testing.T) {
	oldSize, oldFiles, oldDepth := maxMaterialFileBytes, maxFilesPerTree, maxSweepDepth
	t.Cleanup(func() { maxMaterialFileBytes, maxFilesPerTree, maxSweepDepth = oldSize, oldFiles, oldDepth })
	maxMaterialFileBytes, maxFilesPerTree, maxSweepDepth = 1<<20, 3, 4
	root := t.TempDir()
	writeFileRel(t, root, "a/huge.pem", make([]byte, 2<<20))
	writeFileRel(t, root, "b/huge.bin", make([]byte, 2<<20))
	for _, name := range []string{"c/1.pem", "c/2.pem", "c/3.pem"} {
		writeFileRel(t, root, name, fixture(t, "demo-leaf.crt"))
	}
	writeFileRel(t, root, "b/b/b/b/deep.pem", fixture(t, "demo-root.crt"))
	materials, warnings := scanAll(t, root, scanOptions{})
	want := []string{"depth limit (4) exceeded in /", "file count limit (3) reached in /", "file over 1 MiB skipped: /a/huge.pem"}
	if !slices.Equal(warnings, want) {
		t.Errorf("warnings %v, want %v", warnings, want)
	}
	if got := sourceTypesByPath(materials); len(got) != 2 {
		t.Errorf("paths %v", got)
	}
}

// OpenPGP public keys outside the table are left to cdxgen.
func TestSweepLeavesOpenPGPKeys(t *testing.T) {
	key, err := os.ReadFile(filepath.Join("testdata", "openpgp", "rsa-pub.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeFileRel(t, root, "srv/app/key.gpg", key)
	if materials, _ := scanAll(t, root, scanOptions{}); len(materials) != 0 {
		t.Fatalf("materials %+v", materials)
	}
	writeFileRel(t, root, "usr/share/keyrings/key.gpg", key)
	materials, _ := scanAll(t, root, scanOptions{})
	if len(materials) == 0 || !slices.Equal(materials[0].Paths, []string{"/usr/share/keyrings/key.gpg"}) {
		t.Fatalf("materials %+v", materials)
	}
}

// A binary read for --embedded is not read again by the sweep.
func TestSweepWithEmbeddedReadsABinaryOnce(t *testing.T) {
	root := t.TempDir()
	writeFileRel(t, root, "app/server.key", append([]byte("\x7fELF\x02\x01\x01\x00"), fixture(t, "demo-leaf.crt")...))
	materials, _ := scanAll(t, root, scanOptions{Embedded: true})
	if len(materials) != 1 || !slices.Equal(materials[0].SourceTypes, []string{"embedded-binary"}) {
		t.Fatalf("materials %+v", materials)
	}
}

func TestLinuxHostScanDoesNotSweep(t *testing.T) {
	root := t.TempDir()
	writeFileRel(t, root, "home/u/server.crt", fixture(t, "demo-leaf.crt"))
	materials, _, err := inspectLinuxHostTrustMaterials(root)
	if err != nil || len(materials) != 0 {
		t.Fatalf("materials %+v, err %v", materials, err)
	}
}

func TestLooksLikeKeyMaterial(t *testing.T) {
	der := certificateDER(t, "demo-leaf.crt")
	for name, head := range map[string][]byte{
		"DER certificate": der, "cut DER certificate": der[:200], "JKS": {0xfe, 0xed, 0xfe, 0xed},
		"OpenSSH": []byte(openSSHMagic), "PEM": []byte("  \n-----BEGIN X-----\n"),
		"bare PKCS#1":          {0x30, 0x0c, 2, 1, 0, 2, 1, 1, 2, 1, 1, 2, 1, 1},
		"cut encrypted PKCS#8": encodeDERElement(0x30, algorithmElement(oidPBES2Dotted), encodeDERElement(0x04, make([]byte, 9000)))[:4000],
		"cut PKCS#8":           encodeDERElement(0x30, []byte{2, 1, 0}, algorithmElement(oidRSAEncryption), encodeDERElement(0x04, make([]byte, 9000)))[:4000],
		"cut PKCS#12":          encodeDERElement(0x30, []byte{2, 1, 3}, encodeDERElement(0x30, encodeOID(oidData), make([]byte, 9000)))[:4000],
	} {
		if !looksLikeKeyMaterial(head) {
			t.Errorf("%s not recognised", name)
		}
	}
	for name, head := range map[string][]byte{
		"text": []byte("hello -----BEGIN"), "late PEM": []byte(strings.Repeat(" ", 80) + "-----BEGIN X-----"),
		"ELF": []byte("\x7fELF\x02"), "sequence": {0x30, 0x03, 2, 1, 5}, "empty": nil,
		"0 text":     []byte("0 and more text follows here"),
		"DigestInfo": encodeDERElement(0x30, algorithmElement("2.16.840.1.101.3.4.2.1"), encodeDERElement(0x04, make([]byte, 32))),
	} {
		if looksLikeKeyMaterial(head) {
			t.Errorf("%s recognised", name)
		}
	}
}

// A damaged certificate beside a private key is noise, one on its own is not.
func TestSweepDamagedCertificateBesideKey(t *testing.T) {
	damaged := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	key := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	root := t.TempDir()
	writeFileRel(t, root, "deploy/both.pem", append(slices.Clone(damaged), key...))
	materials, _ := scanAll(t, root, scanOptions{})
	if len(materials) != 1 || materials[0].Kind != "private-key" {
		t.Fatalf("materials %+v", materials)
	}
	writeFileRel(t, root, "deploy/alone.pem", damaged)
	if materials, _ := scanAll(t, root, scanOptions{}); len(materials) != 2 {
		t.Fatalf("materials %+v", materials)
	}
}
