package main

import (
	"adv/fake"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"os"
	"strconv"
)

const big = 1024 * 3

type cfg struct{ bits int }

func size(weak bool) int {
	if weak {
		return 1024
	}
	return 4096
}
func gen(n int)                            { rsa.GenerateKey(rand.Reader, n) }
func curve() elliptic.Curve                { return elliptic.P384() }
func generic[T any](v T, c elliptic.Curve) { ecdsa.GenerateKey(c, rand.Reader) }

var changed = 2048

func main() {
	orderings()
	fake.Rsa.GenerateKey(rand.Reader, 512)
	rsa.GenerateKey(rand.Reader, big)
	n, _ := strconv.Atoi(os.Getenv("N"))
	rsa.GenerateKey(rand.Reader, n)
	rsa.GenerateKey(rand.Reader, size(n > 1))
	c := cfg{bits: 1024}
	c.bits = 2048
	rsa.GenerateKey(rand.Reader, c.bits)
	changed = n
	rsa.GenerateKey(rand.Reader, changed)
	gen(2048)
	gen(n)
	ecdsa.GenerateKey(curve(), rand.Reader)
	generic(1, elliptic.P521())
	f := rsa.GenerateKey
	f(rand.Reader, 2048)
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	k.ECDH(k.PublicKey())
	var s crypto.Signer
	s, _ = ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	_ = s
	x := 1024
	p := &x
	*p = 4096
	rsa.GenerateKey(rand.Reader, x)
	http.HandleFunc("/k", func(w http.ResponseWriter, r *http.Request) { helper() })
	http.ListenAndServe(":1", nil)
}
func helper() { rsa.GenerateKey(rand.Reader, 3072) }
func dead()   { rsa.GenerateKey(rand.Reader, 8192) }
