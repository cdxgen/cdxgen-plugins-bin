package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// publicKeyPEM returns a new P-256 public key as a PEM "PUBLIC KEY" block,
// with the digest of its SubjectPublicKeyInfo.
func publicKeyPEM(t testing.TB) (text []byte, spkiSHA256 string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), sha256SumHex(der)
}

// armored returns data as an armoured OpenPGP block.
func armored(t testing.TB, blockType string, data []byte) []byte {
	t.Helper()
	var text bytes.Buffer
	writer, err := armor.Encode(&text, blockType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	text.WriteByte('\n')
	return text.Bytes()
}

// xbpsKeyFile returns a key file as xbps writes it.
func xbpsKeyFile(key []byte, signer string) []byte {
	return fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>public-key</key>
	<data>%s</data>
	<key>public-key-size</key>
	<integer>4096</integer>
	<key>signature-by</key>
	<string>%s</string>
</dict>
</plist>
`, base64.StdEncoding.EncodeToString(key), signer)
}

// publicKeysByPath scans a root and returns its public keys by path.
func publicKeysByPath(t *testing.T, root string) map[string][]trustMaterial {
	t.Helper()
	materials, _ := scanAll(t, root, scanOptions{})
	keys := map[string][]trustMaterial{}
	for _, material := range materials {
		if material.Kind == "public-key" {
			keys[material.Path] = append(keys[material.Path], material)
		}
	}
	return keys
}

// TestKeyringLocations puts one key into every package manager location, in
// the form and under the kind of name that location uses.
func TestKeyringLocations(t *testing.T) {
	binary := openpgpFixture(t, "rsa-pub.gpg")
	text := armored(t, "PGP PUBLIC KEY BLOCK", binary)
	for _, row := range []struct {
		rel, domain string
		data        []byte
	}{
		{"etc/apt/trusted.gpg", "apt", binary},
		{"etc/apt/trusted.gpg.d/a.gpg", "apt", binary},
		{"etc/apt/trusted.gpg.d/a.asc", "apt", text},
		{"etc/apt/keyrings/vendor.asc", "apt", text},
		{"usr/share/keyrings/a.gpg", "apt", binary},
		{"usr/share/keyrings/a.asc", "apt", text},
		{"etc/pki/rpm-gpg/VMWARE-RPM-GPG-KEY", "rpm", text},
		{"etc/pki/rpm-gpg/key with a comment", "rpm", append([]byte("The key of this vendor.\n\n"), text...)},
		{"usr/share/pki/rpm-gpg/RPM-GPG-KEY-a", "rpm", text},
		{"usr/share/distribution-gpg-keys/a/vendor", "rpm", binary},
		{"usr/lib/rpm/gnupg/keys/gpg-pubkey-1-2.asc", "rpm", text},
		{"usr/lib/alt-gpgkeys/pubring.gpg", "rpm", binary},
		{"usr/share/pacman/keyrings/a.gpg", "pacman", binary},
		{"etc/pacman.d/gnupg/pubring.gpg", "pacman", binary},
		{"usr/share/openpgp-keys/gentoo-release.asc", "portage", text},
	} {
		t.Run(row.rel, func(t *testing.T) {
			root := t.TempDir()
			writeFileRel(t, root, row.rel, row.data)
			keys := publicKeysByPath(t, root)["/"+row.rel]
			if len(keys) != 1 {
				t.Fatalf("%d keys reported, want 1", len(keys))
			}
			if keys[0].TrustDomain != row.domain || keys[0].SourceType != "repository-keyring" || keys[0].Fingerprint == "" {
				t.Errorf("trustDomain %q, sourceType %q, fingerprint %q", keys[0].TrustDomain, keys[0].SourceType, keys[0].Fingerprint)
			}
		})
	}
}

// TestKeyringDirectoriesReportKeysOnly: the contents decide in a keyring
// directory, and neither another file there nor a key elsewhere is reported.
func TestKeyringDirectoriesReportKeysOnly(t *testing.T) {
	key, _ := publicKeyPEM(t)
	pgp := armored(t, "PGP PUBLIC KEY BLOCK", openpgpFixture(t, "rsa-pub.gpg"))
	signature := armored(t, "PGP SIGNATURE", []byte{0xc2, 0x00})
	root := t.TempDir()
	for rel, data := range map[string][]byte{
		"etc/pki/rpm-gpg/README":                 []byte("The keys of this vendor.\n"),
		"etc/pki/rpm-gpg/EMPTY-GPG-KEY":          nil,
		"etc/pki/rpm-gpg/BROKEN-GPG-KEY":         []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"),
		"etc/pki/rpm-gpg/SIGNATURE":              signature,
		"etc/apk/keys/broken.rsa.pub":            []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"),
		"var/db/xbps/keys/broken.plist":          xbpsKeyFile([]byte("not a key"), "nobody"),
		"srv/app/key.rsa.pub":                    key,
		"srv/app/etc.asc":                        pgp,
		"var/db/xbps/https___example/repo.plist": xbpsKeyFile(key, "nobody"),
		"usr/share/openpgp-keys/other.asc":       pgp,
	} {
		writeFileRel(t, root, rel, data)
	}
	if keys := publicKeysByPath(t, root); len(keys) != 0 {
		t.Errorf("unexpected keys: %v", keys)
	}
}

// TestSubjectPublicKeyInfoKeys covers the keys of apk-tools and xbps, which
// are not OpenPGP keys.
func TestSubjectPublicKeyInfoKeys(t *testing.T) {
	first, firstSum := publicKeyPEM(t)
	second, secondSum := publicKeyPEM(t)
	third, thirdSum := publicKeyPEM(t)
	root := t.TempDir()
	writeFileRel(t, root, "etc/apk/keys/a@example.org-1.rsa.pub", first)
	writeFileRel(t, root, "usr/share/apk/keys/x86_64/a@example.org-1.rsa.pub", first)
	writeFileRel(t, root, "usr/lib/apk/keys/b.rsa.pub", second)
	writeFileRel(t, root, "var/db/xbps/keys/aa:bb.plist", xbpsKeyFile(third, "Void &amp; friends"))
	keys := publicKeysByPath(t, root)
	for path, want := range map[string]struct {
		domain, sum string
		paths       int
		signers     []string
	}{
		"/etc/apk/keys/a@example.org-1.rsa.pub": {"apk", firstSum, 2, nil},
		"/usr/lib/apk/keys/b.rsa.pub":           {"apk", secondSum, 1, nil},
		"/var/db/xbps/keys/aa:bb.plist":         {"xbps", thirdSum, 1, []string{"Void & friends"}},
	} {
		if len(keys[path]) != 1 {
			t.Errorf("%s: %d keys, want 1", path, len(keys[path]))
			continue
		}
		key := keys[path][0]
		if key.TrustDomain != want.domain || key.SPKISHA256 != want.sum || key.Format != "SPKI" || key.KeyName != "EC-prime256v1" && key.KeyBits != 256 {
			t.Errorf("%s: %+v", path, key)
		}
		if len(key.Paths) != want.paths || !slices.Equal(key.UserIDs, want.signers) {
			t.Errorf("%s: paths %v, userIds %v", path, key.Paths, key.UserIDs)
		}
	}
	if len(keys) != 3 {
		t.Errorf("%d key files reported, want 3", len(keys))
	}
}

// TestSignedByKeys covers the key blocks of deb822 sources files.
func TestSignedByKeys(t *testing.T) {
	text := armored(t, "PGP PUBLIC KEY BLOCK", openpgpFixture(t, "ed25519-pub.gpg"))
	var field strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		if line == "" {
			line = "."
		}
		field.WriteString(" " + line + "\n")
	}
	stanza := "Types: deb\nURIs: https://example.org\n# a comment\n"
	root := t.TempDir()
	writeFileRel(t, root, "etc/apt/sources.list.d/inline.sources", []byte(stanza+"Signed-By:\n"+field.String()+"Suites: stable\n"))
	writeFileRel(t, root, "etc/apt/sources.list.d/path.sources", []byte(stanza+"Signed-By: /usr/share/keyrings/a.gpg\n"))
	writeFileRel(t, root, "etc/apt/sources.list.d/other.sources", []byte(stanza+"Description:\n"+field.String()))
	writeFileRel(t, root, "etc/apt/sources.list.d/old.list", []byte(stanza+"Signed-By:\n"+field.String()))
	keys := publicKeysByPath(t, root)
	if got := keys["/etc/apt/sources.list.d/inline.sources"]; len(got) != 2 || got[0].TrustDomain != "apt" {
		t.Errorf("inline.sources: %v, want the key and its subkey", got)
	}
	if len(keys) != 1 {
		t.Errorf("keys in %d files, want 1", len(keys))
	}
}

// TestKeyringReadsPastUnreadableKeys: a file can hold several armoured
// blocks, and neither a damaged block nor a damaged packet hides the keys
// that follow it.
func TestKeyringReadsPastUnreadableKeys(t *testing.T) {
	rsaKey, edKey := openpgpFixture(t, "rsa-pub.gpg"), openpgpFixture(t, "ed25519-pub.gpg")
	unknown := v4KeyPacket([]byte{4, 0, 0, 0, 1, 99, 0, 1, 1})
	damagedBlock := []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!\n-----END PGP PUBLIC KEY BLOCK-----\n")
	for name, data := range map[string][]byte{
		"two blocks":      append(armored(t, "PGP PUBLIC KEY BLOCK", rsaKey), armored(t, "PGP PUBLIC KEY BLOCK", edKey)...),
		"damaged block":   slices.Concat(armored(t, "PGP PUBLIC KEY BLOCK", rsaKey), damagedBlock, armored(t, "PGP PUBLIC KEY BLOCK", edKey)),
		"unknown packet":  slices.Concat(rsaKey, unknown, edKey),
		"truncated after": slices.Concat(rsaKey, edKey, []byte{0x99, 0xff, 0xff, 4}),
	} {
		entities, err := readOpenPGPEntities(data)
		if err != nil || len(entities) != 3 {
			t.Errorf("%s: %d keys (%v), want 3", name, len(entities), err)
		}
	}
	secret := armored(t, "PGP PRIVATE KEY BLOCK", rsaKey)
	if entities, err := readOpenPGPEntities(secret); err == nil {
		t.Errorf("a private key block gave %d public keys", len(entities))
	}
}

// TestOpenPGPKeyWithWideExponent: go-crypto refuses an RSA key whose public
// exponent is wider than 31 bits, which some old keys have. The facts of such
// a key come from its packet.
func TestOpenPGPKeyWithWideExponent(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte{4, 0x47, 0xcd, 0x4d, 0x58, 1}
	body = append(body, mpiBytes(private.N.Bytes())...)
	wide := append(body, mpiBytes(new(big.Int).Lsh(big.NewInt(1), 40).Bytes())...)
	opaque, err := packet.NewOpaqueReader(bytes.NewReader(v4KeyPacket(wide))).Next()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opaque.Parse(); err == nil {
		t.Fatal("go-crypto reads the key, so the packet reader is not needed")
	}
	entities, err := readOpenPGPEntities(v4KeyPacket(wide))
	if err != nil || len(entities) != 1 {
		t.Fatalf("%d keys, %v", len(entities), err)
	}
	got := entities[0]
	if got.Algorithm != "RSA" || got.KeyStrength != 2048 || got.CreatedAt != "2008-03-04T13:23:36Z" || len(got.Fingerprint) != 40 || !strings.HasSuffix(got.Fingerprint, got.KeyID) {
		t.Errorf("unexpected key: %+v", got)
	}
	for name, damaged := range map[string][]byte{
		"truncated": wide[:len(wide)-1],
		"trailing":  append(slices.Clone(wide), 0),
	} {
		if entities, err := readOpenPGPEntities(v4KeyPacket(damaged)); err == nil {
			t.Errorf("%s: %+v", name, entities)
		}
	}
}

// TestKeyListLimit: the number of keys read from one file is bounded.
func TestKeyListLimit(t *testing.T) {
	one := v4KeyPacket([]byte{4, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1})
	entities, err := readOpenPGPEntities(bytes.Repeat(one, maxOpenPGPKeys+5))
	if err != nil || len(entities) != maxOpenPGPKeys {
		t.Errorf("%d keys, %v", len(entities), err)
	}
	warnings := &warningList{}
	parseFileMaterials(bytes.Repeat(one, maxOpenPGPKeys+5), "/usr/share/keyrings/a.gpg", sourceTypeKeyring, warnings)
	if list := warnings.list(); len(list) != 1 || !strings.Contains(list[0], "OpenPGP key limit") {
		t.Errorf("warnings %v", list)
	}
}

func FuzzPackageKeys(f *testing.F) {
	key, _ := publicKeyPEM(f)
	f.Add(key)
	f.Add(xbpsKeyFile(key, "a &amp; b"))
	f.Add([]byte("Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n AAAA\n -----END PGP PUBLIC KEY BLOCK-----\n"))
	f.Add(v4KeyPacket([]byte{4, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1}))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, name := range []string{"/etc/apk/keys/a", "/var/db/xbps/keys/a.plist", "/etc/apt/sources.list.d/a.sources"} {
			for _, entry := range parseFileMaterials(data, name, sourceTypeKeyring, nil) {
				if entry.material.Kind == "public-key" && entry.material.Fingerprint == "" && entry.material.SPKISHA256 == "" {
					t.Error("a public key without an identity")
				}
			}
		}
		if text := signedByKeys(data); len(text) > len(data)+1 {
			t.Errorf("%d bytes became %d", len(data), len(text))
		}
	})
}
