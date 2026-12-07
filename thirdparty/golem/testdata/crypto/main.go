// Package main exercises the crypto symbols whose classification the crypto
// tests pin: the hash that hides inside hmac.New, the ECDSA signature that
// must stay a plain ECDSA asset, and the ML-DSA parameter set a call states.
package main

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
)

func checksum(data []byte) [sha1.Size]byte {
	return sha1.Sum(data)
}

func tag(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	return mac.Sum(message)
}

func sign(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	return ecdsa.SignASN1(nil, key, digest)
}

func quantumKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA44())
}

func main() {
	fmt.Println(checksum([]byte("x")), tag([]byte("k"), []byte("m")), quantumKey() != nil)
}
