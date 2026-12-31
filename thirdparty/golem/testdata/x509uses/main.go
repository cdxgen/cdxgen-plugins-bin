package main

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
)

// No certificate is loaded, parsed, created or verified in these functions.
func marshalKey(k *rsa.PrivateKey) []byte    { return x509.MarshalPKCS1PrivateKey(k) } //= use, PKCS#1 private key, private-key
func parseKey(der []byte) (any, error)       { return x509.ParsePKCS8PrivateKey(der) } //= parse, PKCS#8 private key, private-key
func parsePublicKey(der []byte) (any, error) { return x509.ParsePKIXPublicKey(der) }   //= parse, PKIX public key, public-key
func algorithm() x509.SignatureAlgorithm     { return x509.SHA256WithRSA }
func usage() x509.KeyUsage                   { return x509.KeyUsageDigitalSignature }
func isUnknownAuthority(err error) bool {
	return errors.As(err, new(x509.UnknownAuthorityError))
}
func name() pkix.Name                    { return pkix.Name{CommonName: "example"} }
func parameterOnly(_ *x509.Certificate)  {}
func readField(c *x509.Certificate) bool { return c.IsCA }
func emptyPool() *x509.CertPool          { return x509.NewCertPool() }

// These functions work on a certificate.
func parse(der []byte) (*x509.Certificate, error) { return x509.ParseCertificate(der) } //= parse, X.509 certificate, public-key
func parseAll(der []byte) ([]*x509.Certificate, error) {
	return x509.ParseCertificates(der) //= parse, X.509 certificate, public-key
}
func verify(c *x509.Certificate) error {
	_, err := c.Verify(x509.VerifyOptions{}) //= verify, X.509 certificate, public-key
	return err
}

func main() {}
