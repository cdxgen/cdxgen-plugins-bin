package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"time"
)

func certificateMethods(c, parent *x509.Certificate, signed, signature []byte) {
	_ = c.CheckSignature(x509.SHA1WithRSA, signed, signature)      //= verify, X.509 certificate, public-key, SHA1WithRSA
	_ = c.CheckSignature(c.SignatureAlgorithm, signed, signature)  //= verify, X.509 certificate, public-key
	_ = c.CheckSignatureFrom(parent)                               //= verify, X.509 certificate, public-key
	_ = c.VerifyHostname("example.com")                            //= verify, X.509 certificate, -
	_ = parent.CheckSignature(chosen(), signed, signature)         //= verify, X.509 certificate, public-key, ECDSAWithSHA256+SHA256WithRSA
	_ = c.CheckSignature(x509.UnknownSignatureAlgorithm, nil, nil) //= verify, X.509 certificate, public-key
	_ = (*x509.Certificate).CheckSignatureFrom(c, parent)          //= verify, X.509 certificate, public-key
}

func chosen() x509.SignatureAlgorithm {
	if len(os.Args) > 1 {
		return x509.ECDSAWithSHA256
	}
	return x509.SHA256WithRSA
}

// A type that embeds a certificate or a pool has their methods.
type wrapped struct {
	*x509.Certificate
	Pool *x509.CertPool
}

func embedded(w wrapped) {
	_, _ = w.Verify(x509.VerifyOptions{Roots: w.Pool}) //= verify, X.509 certificate, public-key
}

func pools(data []byte, c *x509.Certificate) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(data)      //= parse, X.509 certificate, public-key
	pool.AddCert(c)                    //= use, X.509 certificate, public-key
	pool.AddCertWithConstraint(c, nil) //= use, X.509 certificate, public-key
	system, _ := x509.SystemCertPool() //= use, X.509 certificate, public-key
	x509.SetFallbackRoots(system)      //= use, X.509 certificate, public-key
	_ = system.Equal(pool.Clone())
	_ = pool.Subjects()
}

func issue(parent *x509.Certificate, signer any) {
	template := &x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA, KeyUsage: x509.KeyUsageCertSign}
	_, _ = x509.CreateCertificate(rand.Reader, template, parent, nil, signer) //= issue-certificate, X.509 certificate, public-key, SHA1WithRSA
}

func requests(der []byte, signer any) {
	template := x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA1}
	_, _ = x509.CreateCertificateRequest(rand.Reader, &template, signer) //= request-certificate, X.509 certificate, public-key, ECDSAWithSHA1
	request, _ := x509.ParseCertificateRequest(der)                      //= parse, X.509 certificate, public-key
	_ = request.CheckSignature()                                         //= verify, X.509 certificate, public-key
}

func revocation(der []byte, issuer *x509.Certificate, signer crypto.Signer) {
	list, _ := x509.ParseRevocationList(der) //= parse, X.509 revocation list, -
	_ = list.CheckSignatureFrom(issuer)      //= use, X.509 certificate, public-key / verify, X.509 revocation list, public-key
	template := &x509.RevocationList{SignatureAlgorithm: x509.SHA384WithRSA}
	_, _ = x509.CreateRevocationList(rand.Reader, template, issuer, signer)                    //= sign, X.509 revocation list, private-key+public-key, SHA384WithRSA / use, X.509 certificate, private-key+public-key
	old, _ := x509.ParseCRL(der)                                                               //= parse, X.509 revocation list, -
	_, _ = x509.ParseDERCRL(der)                                                               //= parse, X.509 revocation list, -
	_ = issuer.CheckCRLSignature(old)                                                          //= use, X.509 certificate, public-key / verify, X.509 revocation list, public-key
	_, _ = issuer.CreateCRL(rand.Reader, signer, nil, time.Time{}, old.TBSCertList.NextUpdate) //= sign, X.509 revocation list, private-key+public-key / use, X.509 certificate, private-key+public-key
	_ = old.HasExpired(time.Time{})
}

// The key that signs a list names the algorithm, as it does for a certificate.
func revocationKeys(issuer *x509.Certificate, key *ecdsa.PrivateKey) {
	generated, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)                          //= key-generation, ECDSA-P384, private-key
	_, _ = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{}, issuer, generated) //= sign, ECDSA-P384, private-key+public-key / use, X.509 certificate, private-key+public-key
	_, _ = issuer.CreateCRL(rand.Reader, key, nil, time.Time{}, time.Time{})                 //= sign, ecdsa, private-key+public-key / use, X.509 certificate, private-key+public-key
}

func keys(der []byte, ec *ecdsa.PrivateKey, key *rsa.PrivateKey) {
	_, _ = x509.ParsePKCS1PrivateKey(der)           //= parse, PKCS#1 private key, private-key
	_, _ = x509.ParseECPrivateKey(der)              //= parse, EC private key, private-key
	_, _ = x509.ParsePKCS1PublicKey(der)            //= parse, PKCS#1 public key, public-key
	_, _ = x509.MarshalPKCS8PrivateKey(key)         //= use, PKCS#8 private key, private-key
	_, _ = x509.MarshalECPrivateKey(ec)             //= use, EC private key, private-key
	_ = x509.MarshalPKCS1PublicKey(&key.PublicKey)  //= use, PKCS#1 public key, public-key
	_, _ = x509.MarshalPKIXPublicKey(&ec.PublicKey) //= use, PKIX public key, public-key
}

func encrypted(block *pem.Block, secret []byte) {
	if x509.IsEncryptedPEMBlock(block) {
		_, _ = x509.DecryptPEMBlock(block, secret) //= decrypt, encrypted PEM block, password
	}
	_, _ = x509.EncryptPEMBlock(rand.Reader, block.Type, block.Bytes, secret, x509.PEMCipherDES) //= encrypt, encrypted PEM block, password, PEMCipherDES
}

// The names below state nothing about a certificate or a key that is used.
var byName = map[string]x509.SignatureAlgorithm{
	"SHA1-RSA": x509.SHA1WithRSA,
	"MD5-RSA":  x509.MD5WithRSA,
}

func namesOnly(c *x509.Certificate, err error) (string, bool) {
	if err == x509.ErrUnsupportedAlgorithm || err == x509.IncorrectPasswordError {
		return err.Error(), false
	}
	if _, ok := err.(x509.HostnameError); ok || c.PublicKeyAlgorithm == x509.RSA {
		return c.PublicKeyAlgorithm.String(), c.Equal(c)
	}
	oid, _ := x509.ParseOID("1.2.3")
	other, _ := x509.OIDFromInts([]uint64{1, 2, 3})
	_ = oid.Equal(other) || oid.EqualASN1OID(asn1.ObjectIdentifier{1, 2, 3})
	_ = x509.ExtKeyUsageServerAuth.String() + x509.KeyUsageCertSign.String() + x509.SHA256WithRSA.String()
	subject := pkix.Name{Organization: []string{"example"}}
	sequence := subject.ToRDNSequence()
	subject.FillFromRDNSequence(&sequence)
	return subject.String() + sequence.String() + c.Subject.CommonName, false
}
