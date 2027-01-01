package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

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
}
