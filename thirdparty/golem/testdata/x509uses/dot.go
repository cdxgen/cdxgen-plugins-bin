package main

import . "crypto/x509"

func dotImport(der []byte) (*Certificate, SignatureAlgorithm) {
	c, _ := ParseCertificate(der) //= parse, X.509 certificate, public-key
	_, _ = ParseECPrivateKey(der) //= parse, EC private key, private-key
	return c, SHA256WithRSA
}
