// Package main exercises the crypto symbols whose classification the crypto
// tests pin: the hash that hides inside hmac.New, the ECDSA signature that
// must stay a plain ECDSA asset, the ML-DSA parameter set a call states,
// and the enclosing functions the call graph joins at function grain.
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

// legacyToken hashes with the same algorithm as checksum from another
// function in the same file.
func legacyToken(seed []byte) [sha1.Size]byte {
	return sha1.Sum(seed)
}

func tag(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	return mac.Sum(message)
}

type signer struct{}

func (s *signer) sign(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	return ecdsa.SignASN1(nil, key, digest)
}

func quantumKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA44())
}

// withFallback hashes inside a function literal, which counts as part of
// the declared function: the call graph has no node for the literal itself.
func withFallback(data []byte) [sha1.Size]byte {
	fallback := func() [sha1.Size]byte {
		return sha1.Sum(data)
	}
	return fallback()
}

func main() {
	fmt.Println(checksum([]byte("x")), legacyToken([]byte("s")), tag([]byte("k"), []byte("m")), quantumKey() != nil, withFallback([]byte("f")))
}
