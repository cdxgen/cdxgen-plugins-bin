package main

import (
	"crypto/ecdsa"
	other "crypto/elliptic"
	"crypto/rand"
	. "crypto/rsa"

	sha1 "example.com/golem/cryptodetail/sha1"
)

// localKeys has the method names of the standard packages and is none of
// them.
type localKeys struct{}

func (localKeys) GenerateKey(random any, bits int) {}

func (localKeys) CreateCertificate(args ...any) {}

func dotted() {
	_, _ = GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(other.P521(), rand.Reader)
	localKeys{}.GenerateKey(rand.Reader, 1024)
	localKeys{}.CreateCertificate(nil)
	sha1.Sum(nil)
}
