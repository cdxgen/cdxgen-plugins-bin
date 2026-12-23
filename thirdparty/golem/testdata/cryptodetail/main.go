// Package main exercises the values crypto calls take: sizes, curves,
// parameter sets and signing keys, written at the call or reaching it through
// variables, fields, results and parameters. Each use is on its own line.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"os"
	"strconv"
)

const rsaBits = 4096

type options struct {
	bits  int
	curve elliptic.Curve
}

func literal() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = rsa.GenerateKey(rand.Reader, rsaBits)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, _ = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	_, _ = ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	_, _ = ecdh.P384().GenerateKey(rand.Reader)
}

func variable() {
	bits := 3072
	_, _ = rsa.GenerateKey(rand.Reader, bits)
	curve := elliptic.P521()
	_, _ = ecdsa.GenerateKey(curve, rand.Reader)
	agreement := ecdh.P256()
	key, _ := agreement.GenerateKey(rand.Reader)
	peer, _ := agreement.NewPublicKey(nil)
	_, _ = key.ECDH(peer)
}

func field() {
	o := options{bits: 2048, curve: elliptic.P384()}
	_, _ = rsa.GenerateKey(rand.Reader, o.bits)
	_, _ = ecdsa.GenerateKey(o.curve, rand.Reader)
}

func modulus() int { return 7680 }

func result() {
	_, _ = rsa.GenerateKey(rand.Reader, modulus())
}

func sized(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}

func onCurve(curve elliptic.Curve) {
	_, _ = ecdsa.GenerateKey(curve, rand.Reader)
}

func branch() {
	bits := 2048
	if len(os.Args) > 1 {
		bits = 4096
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}

// unknownBranch may use the environment's size, so no size is stated.
func unknownBranch() {
	bits := 2048
	if len(os.Args) > 1 {
		bits, _ = strconv.Atoi(os.Getenv("BITS"))
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}

func environment() {
	bits, _ := strconv.Atoi(os.Getenv("BITS"))
	_, _ = rsa.GenerateKey(rand.Reader, bits)
	_, _ = ecdsa.GenerateKey(curveNamed(os.Getenv("CURVE")), rand.Reader)
}

func curveNamed(name string) elliptic.Curve {
	if name == "p256" {
		return elliptic.P256()
	}
	var params *elliptic.CurveParams
	return params
}

// Exported takes its size from callers this package does not see.
func Exported(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}

func signing(digest []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	sum := sha256.Sum256(digest)
	_, _ = ecdsa.SignASN1(rand.Reader, key, sum[:])
}

func issueAuthority() {
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	template := &x509.Certificate{IsCA: true}
	_, _ = x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
}

func issueLeaf(parent *x509.Certificate) {
	key, _ := rsa.GenerateKey(rand.Reader, 3072)
	template := x509.Certificate{}
	_, _ = x509.CreateCertificate(rand.Reader, &template, parent, &key.PublicKey, key)
}

func issueUnknown(template *x509.Certificate, signer any) {
	_, _ = x509.CreateCertificate(rand.Reader, template, template, nil, signer)
}

func issueCopied(parent *x509.Certificate, key ed25519.PrivateKey) {
	authority := x509.Certificate{IsCA: true}
	_, _ = x509.CreateCertificate(rand.Reader, &authority, parent, nil, key)
}

func issueChanged(parent *x509.Certificate, key ed25519.PrivateKey) {
	changed := x509.Certificate{}
	prepare(&changed)
	_, _ = x509.CreateCertificate(rand.Reader, &changed, parent, nil, key)
}

func prepare(c *x509.Certificate) { c.IsCA = len(os.Args) > 1 }

func request(key ed25519.PrivateKey) {
	_, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
}

func requestCurve() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
}

var packageBits = 2048

var changedBits = 2048

func globals() {
	_, _ = rsa.GenerateKey(rand.Reader, packageBits)
	_, _ = rsa.GenerateKey(rand.Reader, changedBits)
	changedBits = len(os.Args)
}

func escaped(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}

var run = escaped

func zeroBranch() {
	bits := 0
	if len(os.Args) > 1 {
		bits = 2048
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}

func doubling() {
	for bits := 1024; bits < 8192; bits *= 2 {
		_, _ = rsa.GenerateKey(rand.Reader, bits)
	}
}

func mutate(o *options) { o.bits, _ = strconv.Atoi(os.Getenv("BITS")) }

func mutated() {
	o := options{bits: 2048}
	mutate(&o)
	_, _ = rsa.GenerateKey(rand.Reader, o.bits)
}

func parameterSets() {
	set := mldsa.MLDSA87()
	_, _ = mldsa.GenerateKey(set)
	_, _ = mldsa.NewPrivateKey(set, nil)
	public, _ := mldsa.NewPublicKey(mldsa.MLDSA44(), nil)
	_ = mldsa.Verify(public, nil, nil, nil)
}

func main() {
	globals()
	run(len(os.Args))
	zeroBranch()
	doubling()
	mutated()
	parameterSets()
	dotted()
	literal()
	variable()
	field()
	result()
	sized(1024)
	onCurve(elliptic.P256())
	onCurve(elliptic.P384())
	branch()
	unknownBranch()
	environment()
	signing(nil)
	issueAuthority()
	issueLeaf(nil)
	issueUnknown(nil, nil)
	issueCopied(nil, nil)
	issueChanged(nil, nil)
	request(nil)
	requestCurve()
}
