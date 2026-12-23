package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
)

// The comment on each use names the values that can reach it, as the Go
// memory model has them.

func addressed() {
	x := 1024
	p := &x
	x = 2048
	_ = p
	rsa.GenerateKey(rand.Reader, x) // RSA-2048
}

func addressedBranch() {
	x := 1024
	p := &x
	if len(os.Args) > 1 {
		*p = 4096
	}
	rsa.GenerateKey(rand.Reader, x) // RSA-1024 RSA-4096
}

func fieldBranch() {
	c := cfg{bits: 2048}
	if len(os.Args) > 1 {
		c.bits = 4096
	}
	rsa.GenerateKey(rand.Reader, c.bits) // RSA-2048 RSA-4096
}

func fieldLater() {
	c := cfg{bits: 2048}
	rsa.GenerateKey(rand.Reader, c.bits) // RSA-2048
	c.bits = 4096
	rsa.GenerateKey(rand.Reader, c.bits) // RSA-4096
}

func copied() {
	c := cfg{bits: 1024}
	c.bits = 2048
	d := c
	c.bits = 4096
	rsa.GenerateKey(rand.Reader, d.bits) // RSA-2048
}

func capturedAfter() {
	x := 1024
	x = 2048
	func() {
		rsa.GenerateKey(rand.Reader, x) // RSA-2048
	}()
}

func capturedLaterStore() {
	x := 2048
	show := func() {
		rsa.GenerateKey(rand.Reader, x) // RSA-2048 RSA-4096
	}
	show()
	x = 4096
	show()
}

func capturedWriter() {
	x := 1024
	x = 2048
	grow := func() { x = 4096 }
	grow()
	rsa.GenerateKey(rand.Reader, x) // RSA-2048 RSA-4096
}

func deferred() {
	x := 1024
	x = 2048
	defer func() {
		rsa.GenerateKey(rand.Reader, x) // RSA-2048 RSA-4096
	}()
	x = 4096
}

func concurrent() {
	x := 2048
	done := make(chan struct{})
	go func() {
		x = 4096
		close(done)
	}()
	rsa.GenerateKey(rand.Reader, x) // RSA-2048 RSA-4096
	<-done
}

func concurrentReader() {
	c := cfg{bits: 1024}
	c.bits = 2048
	go func() {
		rsa.GenerateKey(rand.Reader, c.bits) // RSA-2048
	}()
}

func loop() {
	x := 2048
	p := &x
	for range 3 {
		rsa.GenerateKey(rand.Reader, x) // RSA-2048 RSA-4096
		*p = 4096
	}
}

func loopOverwritten() {
	c := cfg{bits: 1024}
	for range 3 {
		c.bits = 2048
		rsa.GenerateKey(rand.Reader, c.bits) // RSA-2048
	}
}

func setOnlyInABranch() {
	var c cfg
	if len(os.Args) > 1 {
		c.bits = 2048
	}
	rsa.GenerateKey(rand.Reader, c.bits) // rsa
}

func curveOverwritten() {
	c := struct{ curve elliptic.Curve }{elliptic.P224()}
	c.curve = elliptic.P384()
	ecdsa.GenerateKey(c.curve, rand.Reader) // ECDSA-P384
}

func setOverwritten() {
	set := mldsa.MLDSA44()
	p := &set
	*p = mldsa.MLDSA87()
	mldsa.GenerateKey(set) // ML-DSA-87
}

func signerOverwritten(parent *x509.Certificate, key *rsa.PrivateKey) {
	_, edwards, _ := ed25519.GenerateKey(rand.Reader)
	var signer any
	p := &signer
	signer = key
	*p = edwards
	x509.CreateCertificate(rand.Reader, parent, parent, nil, signer) // X.509 certificate, Ed25519
}

func authorityCleared(parent *x509.Certificate, key ed25519.PrivateKey) {
	t := x509.Certificate{IsCA: true}
	t.IsCA = false
	x509.CreateCertificate(rand.Reader, &t, parent, nil, key) // X.509 certificate, Ed25519 isCA=false
}

func authoritySometimes(parent *x509.Certificate, key ed25519.PrivateKey) {
	t := &x509.Certificate{}
	if len(os.Args) > 1 {
		t.IsCA = true
	}
	x509.CreateCertificate(rand.Reader, t, parent, nil, key) // X.509 certificate, Ed25519
}

func authorityAfter(parent *x509.Certificate, key ed25519.PrivateKey) {
	t := &x509.Certificate{}
	x509.CreateCertificate(rand.Reader, t, parent, nil, key) // X.509 certificate, Ed25519 isCA=false
	t.IsCA = true
	x509.CreateCertificate(rand.Reader, t, parent, nil, key) // X.509 certificate, Ed25519 isCA=true
}

func orderings() {
	addressed()
	addressedBranch()
	fieldBranch()
	fieldLater()
	copied()
	capturedAfter()
	capturedLaterStore()
	capturedWriter()
	deferred()
	concurrent()
	concurrentReader()
	loop()
	loopOverwritten()
	setOnlyInABranch()
	curveOverwritten()
	setOverwritten()
	signerOverwritten(nil, nil)
	authorityCleared(nil, nil)
	authoritySometimes(nil, nil)
	authorityAfter(nil, nil)
}
