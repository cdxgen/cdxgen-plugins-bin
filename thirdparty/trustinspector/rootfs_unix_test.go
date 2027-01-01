//go:build unix

package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Symlinks cannot take the scan outside the root, whether the link is the
// final component (etc/ssl/cert.pem) or a parent directory (etc/pki), and a
// FIFO in a trust directory does not block the scan.
func TestScanStaysInsideRoot(t *testing.T) {
	outside := t.TempDir()
	writeFileRel(t, outside, "host-root.pem", fixture(t, "demo-root.crt"))
	writeFileRel(t, outside, "pki/tls/certs/host-root.pem", fixture(t, "demo-root.crt"))

	root := t.TempDir()
	writeFileRel(t, root, "etc/ssl/certs/image.pem", fixture(t, "demo-leaf.crt"))
	if err := os.Symlink(filepath.Join(outside, "host-root.pem"), filepath.Join(root, "etc", "ssl", "cert.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "pki"), filepath.Join(root, "etc", "pki")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "etc", "ssl", "certs", "trap.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan []trustMaterial, 1)
	go func() {
		materials, _, err := scanRootfsTrustMaterials(root, scanOptions{Embedded: true, ExtraDirs: []string{"etc/pki"}})
		if err != nil {
			t.Error(err)
		}
		done <- materials
	}()
	select {
	case materials := <-done:
		if len(materials) != 1 || materials[0].Path != "/etc/ssl/certs/image.pem" {
			t.Fatalf("expected only the image's own certificate, got %d materials: %+v", len(materials), materials)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scan blocked on the FIFO")
	}
}

// TestLinkedTrustMaterial: a certificate or key linked into a store or a
// keyring directory counts as being there, and no link leads out of the root.
func TestLinkedTrustMaterial(t *testing.T) {
	outside := t.TempDir()
	writeFileRel(t, outside, "secret.pem", fixture(t, "demo-leaf.crt"))
	root := t.TempDir()
	writeFileRel(t, root, "opt/vendor/ca.pem", fixture(t, "demo-root.crt"))
	writeFileRel(t, root, "opt/vendor/bad.pem", fixture(t, "demo-secp256k1.crt"))
	writeFileRel(t, root, "opt/vendor/plain.pem", fixture(t, "demo-prime256v1.crt"))
	writeFileRel(t, root, "opt/vendor/key.gpg", openpgpFixture(t, "rsa-pub.gpg"))
	writeFileRel(t, root, "etc/ssl/private/key.pem", privateKeyHeaderPEM(t, "PRIVATE KEY"))
	for link, target := range map[string]string{
		"etc/ssl/certs/relative.pem":                  "../../../opt/vendor/ca.pem",
		"etc/ssl/certs/absolute.pem":                  "/opt/vendor/ca.pem",
		"etc/pki/ca-trust/source/blocklist/bad.pem":   "/opt/vendor/bad.pem",
		"usr/share/keyrings/vendor.gpg":               "/opt/linked/key.gpg",
		"opt/linked":                                  "vendor",
		"etc/ssl/certs/loop.pem":                      "loop.pem",
		"etc/ssl/certs/dangling.pem":                  "/opt/missing.pem",
		"etc/ssl/certs/directory.pem":                 "/opt/vendor",
		"etc/ssl/certs/outside.pem":                   outside + "/secret.pem",
		"etc/ssl/certs/climbing.pem":                  "../../../../../../../../../../../.." + outside + "/secret.pem",
		"etc/ssl/certs/key.pem":                       "/etc/ssl/private/key.pem",
		"usr/share/pki/ca-trust-source/anchors/a.pem": strings.Repeat("./", maxLinkParts+1) + "b.pem",
	} {
		path := filepath.Join(root, link)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			// A very long target is refused by some file systems.
			if len(target) > 1000 {
				continue
			}
			t.Fatal(err)
		}
	}
	materials, _ := scanAll(t, root, scanOptions{})
	got := map[string]string{}
	for _, material := range materials {
		got[material.Path] = material.Kind + " " + material.TrustDomain + " " + material.SourceType
		if slices.ContainsFunc(material.Paths, func(path string) bool { return strings.Contains(path, "secret") }) {
			t.Errorf("a file outside the root was read: %v", material.Paths)
		}
	}
	want := map[string]string{
		"/opt/vendor/ca.pem":       "certificate ca-store ca-store",
		"/opt/vendor/bad.pem":      "certificate ca-distrusted ca-blocklist",
		"/opt/vendor/plain.pem":    "certificate generic generic",
		"/opt/vendor/key.gpg":      "public-key apt repository-keyring",
		"/etc/ssl/private/key.pem": "private-key  generic",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}
