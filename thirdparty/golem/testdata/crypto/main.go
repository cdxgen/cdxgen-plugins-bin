// Package main exercises the crypto symbols whose classification the crypto
// tests pin: the hash that hides inside hmac.New, the ECDSA signature that
// must stay a plain ECDSA asset, the ML-DSA parameter set a call states,
// and the enclosing functions the call graph joins at function grain.
package main

import (
	"crypto/ecdsa"
	"crypto/md5"
	"iter"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"hash"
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

// packageDigest is hashed while the package initialises, outside any
// declared function: the call graph names that code the package's init.
var packageDigest = sha1.Sum([]byte("package"))

// init is a declared init function, which the call graph numbers init#N.
func init() {
	_ = sha256.Sum256([]byte("init"))
}

type digester struct{}

// digest has a value receiver, which the call graph renders without a star.
func (digester) digest(data []byte) [sha256.Size]byte {
	return sha256.Sum256(data)
}

// generic is a generic function; the call graph names its origin.
func generic[T ~[]byte](data T) [sha256.Size]byte {
	return sha256.Sum256(data)
}

// twoLiterals holds two literals and a nested one, which the call graph
// numbers twoLiterals$1, twoLiterals$2 and twoLiterals$2$1.
func twoLiterals(data []byte) ([md5.Size]byte, [sha1.Size]byte) {
	first := func() [md5.Size]byte {
		return md5.Sum(data)
	}
	second := func() [sha1.Size]byte {
		inner := func() [sha1.Size]byte {
			return sha1.Sum(data)
		}
		return inner()
	}
	return first(), second()
}

func chunks(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		yield(data)
	}
}

// rangeOverFunc hashes inside the body of a range-over-func loop, which Go
// compiles into the anonymous function rangeOverFunc$1.
func rangeOverFunc(data []byte) (sum [sha256.Size]byte) {
	for chunk := range chunks(data) {
		sum = sha256.Sum256(chunk)
	}
	return sum
}

// packageHasher is a literal outside every declared function: its name in
// the call graph follows the package's initialization order, so the crypto
// use inside carries no function rather than a guessed one.
var packageHasher = func(data []byte) [md5.Size]byte {
	return md5.Sum(data)
}

func main() {
	a, b := twoLiterals([]byte("t"))
	fmt.Println(a, b, rangeOverFunc([]byte("r")), packageHasher([]byte("p")))
	fmt.Println((&signer{}).sign(nil, nil))
	key, err := quantumKey()
	fmt.Println(checksum([]byte("x")), legacyToken([]byte("s")), tag([]byte("k"), []byte("m")), key != nil, err, withFallback([]byte("f")))
	fmt.Println(packageDigest, digester{}.digest([]byte("d")), generic([]byte("g")), opaqueMAC([]byte("o")))
}

// opaqueMAC passes hmac.New a hash the call does not name, so the HMAC
// stays a plain HMAC without an OID rather than a guessed one.
func opaqueMAC(key []byte) []byte {
	mac := hmac.New(func() hash.Hash { return sha256.New() }, key)
	return mac.Sum(nil)
}
