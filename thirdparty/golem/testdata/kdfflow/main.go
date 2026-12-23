// Package main hands a secret from the environment to each key derivation of
// the standard library.
package main

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/pbkdf2"
	"crypto/sha256"
	"os"
)

func password() {
	_, _ = pbkdf2.Key(sha256.New, os.Getenv("APP_PASSWORD"), []byte("salt"), 600000, 32) // crypto/pbkdf2.Key
}

func derive() {
	_, _ = hkdf.Key(sha256.New, []byte(os.Getenv("APP_SECRET")), nil, "a", 32) // crypto/hkdf.Key
}

func extract() {
	_, _ = hkdf.Extract(sha256.New, []byte(os.Getenv("APP_SECRET")), nil) // crypto/hkdf.Extract
}

func expand() {
	_, _ = hkdf.Expand(sha256.New, []byte(os.Getenv("APP_SECRET")), "a", 32) // crypto/hkdf.Expand
}

func recipient() {
	kem := hpke.MLKEM768X25519()
	key, _ := kem.NewPrivateKey([]byte(os.Getenv("APP_KEY")))
	_, _ = hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), nil, nil) // crypto/hpke.Open
}

func main() {
	password()
	derive()
	extract()
	expand()
	recipient()
	seal(nil)
}

// seal encrypts to a recipient with each half of a suite named at the call.
func seal(public hpke.PublicKey) {
	_, _ = hpke.Seal(public, hpke.HKDFSHA384(), hpke.ChaCha20Poly1305(), nil, nil)
	_ = hpke.DHKEM(ecdh.P384())
}
