package analyzer

import (
	"testing"
)

// The OID registry golem's crypto tables must agree with. Every entry cites
// the assignment it comes from, and the lists below are written from those
// sources, not from crypto.go: TestCryptoOIDsMatchRegistry compares the
// tables against them, so a wrong table entry and a wrong citation both
// fail.
//
// Sources used:
//   - RFC 1321 (MD5), RFC 3370 (id-sha1), RFC 4231 and RFC 8018 appendix
//     B.1 (HMAC per hash), the RSA Data Security digestAlgorithm arc
//     (hmacWithMD5)
//   - RFC 8017 (RSA), RFC 8018 (PBKDF2), RFC 8032 (Ed25519), RFC 8410
//     (X25519), RFC 3565 (AES)
//   - NIST CSOR as published for FIPS 180-4, FIPS 202, FIPS 203 and
//     FIPS 204 (the 2.16.840.1.101.3.4 arc)
//   - TeleTrust (1.3.36) for DES, the X.500 algorithms arc (2.5.8) for RSA,
//     and ANSI X9.62 via RFC 5480 (id-ecPublicKey) for ECDSA
//   - RFC 5480 section 2.1.1.1 (named NIST curves) and RFC 5480 section
//     2.1.2 (id-ecDH)
type oidExpectation struct {
	oid    string
	source string
}

// registryOIDs lists every catalog row whose OID is fixed by the registries.
// TestCryptoOIDsMatchRegistry fails on a catalog row missing here, so a new
// row cannot skip the citation.
var registryOIDs = map[string]oidExpectation{
	"crypto/md5.New":       {"1.2.840.113549.2.5", "RFC 1321 section 3.2, id-md5"},
	"crypto/md5.Sum":       {"1.2.840.113549.2.5", "RFC 1321 section 3.2, id-md5"},
	"crypto/sha1.New":      {"1.3.14.3.2.26", "OIW sha1, carried as id-sha1 by RFC 3370 section 2.1"},
	"crypto/sha1.Sum":      {"1.3.14.3.2.26", "OIW sha1, carried as id-sha1 by RFC 3370 section 2.1"},
	"crypto/sha256.New":    {"2.16.840.1.101.3.4.2.1", "NIST CSOR id-sha256 (FIPS 180-4)"},
	"crypto/sha256.Sum256": {"2.16.840.1.101.3.4.2.1", "NIST CSOR id-sha256 (FIPS 180-4)"},
	"crypto/sha512.Sum512": {"2.16.840.1.101.3.4.2.3", "NIST CSOR id-sha512 (FIPS 180-4)"},
	"crypto/aes.NewCipher": {"2.16.840.1.101.3.4.1", "NIST CSOR aes arc (RFC 3565 section 4.1)"},
	// TeleTrust's desECB_pad. Go's crypto/des exposes a raw block cipher and
	// no IETF OID identifies it mode-free; this is the same value cdxgen's
	// crypto-oid.json carries for des.
	"crypto/des.NewCipher": {"1.3.36.3.1.1", "TeleTrust desECB_pad (1.3.36.3.1.1)"},
	// The X.500 algorithms arc's RSA. RFC 8017's rsaEncryption
	// (1.2.840.113549.1.1.1) is the conventional OID; this arc's value is
	// registered too and is what cdxgen's registry carries for rsa, so a
	// golem RSA key and a rusi RSA key land on one component.
	"crypto/rsa.GenerateKey":                        {"2.5.8.1.1", "X.500 algorithms id-alg-rsa (2.5.8.1.1)"},
	"crypto/ed25519.Sign":                           {"1.3.101.112", "RFC 8032 section 10.1.2, id-Ed25519"},
	"crypto/sha3.New256":                            {"2.16.840.1.101.3.4.2.8", "NIST CSOR id-sha3-256 (FIPS 202)"},
	"crypto/sha3.Sum256":                            {"2.16.840.1.101.3.4.2.8", "NIST CSOR id-sha3-256 (FIPS 202)"},
	"crypto/ecdsa.SignASN1":                         {"1.2.840.10045.2.1", "ANSI X9.62 id-ecPublicKey, carried by RFC 5480 section 2.1"},
	"crypto/ecdsa.GenerateKey":                      {"1.2.840.10045.2.1", "ANSI X9.62 id-ecPublicKey, carried by RFC 5480 section 2.1"},
	"crypto/ecdh.X25519":                            {"1.3.101.110", "RFC 8410 section 3, id-X25519"},
	"crypto/rsa.GenerateMultiPrimeKey":              {"2.5.8.1.1", "X.500 algorithms id-alg-rsa (2.5.8.1.1)"},
	"crypto/ecdh.P256":                              {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH; the curve OID is in curveOid"},
	"crypto/ecdh.P384":                              {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH; the curve OID is in curveOid"},
	"crypto/ecdh.P521":                              {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH; the curve OID is in curveOid"},
	"crypto/ecdh.GenerateKey":                       {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH"},
	"crypto/ecdh.NewPrivateKey":                     {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH"},
	"crypto/ecdh.NewPublicKey":                      {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH"},
	"crypto/hpke.DHKEM":                             {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH"},
	"crypto/hpke.MLKEM768":                          {"2.16.840.1.101.3.4.4.2", "NIST CSOR, id-alg-ml-kem-768"},
	"crypto/hpke.MLKEM1024":                         {"2.16.840.1.101.3.4.4.3", "NIST CSOR, id-alg-ml-kem-1024"},
	"crypto/hpke.HKDFSHA256":                        {"1.2.840.113549.1.9.16.3.28", "RFC 8619 section 2"},
	"crypto/hpke.HKDFSHA384":                        {"1.2.840.113549.1.9.16.3.29", "RFC 8619 section 2"},
	"crypto/hpke.HKDFSHA512":                        {"1.2.840.113549.1.9.16.3.30", "RFC 8619 section 2"},
	"crypto/hpke.SHAKE128":                          {"2.16.840.1.101.3.4.2.11", "NIST CSOR, id-shake128"},
	"crypto/hpke.SHAKE256":                          {"2.16.840.1.101.3.4.2.12", "NIST CSOR, id-shake256"},
	"crypto/hpke.AES128GCM":                         {"2.16.840.1.101.3.4.1.6", "NIST CSOR, id-aes128-GCM"},
	"crypto/hpke.AES256GCM":                         {"2.16.840.1.101.3.4.1.46", "NIST CSOR, id-aes256-GCM"},
	"crypto/hpke.ChaCha20Poly1305":                  {"1.2.840.113549.1.9.16.3.18", "RFC 8103 section 4, id-alg-AEADChaCha20Poly1305"},
	"crypto/ecdh.ECDH":                              {"1.3.132.1.12", "RFC 5480 section 2.1.2, id-ecDH"},
	"crypto/pbkdf2.Key":                             {"1.2.840.113549.1.5.12", "RFC 8018 section A.2, id-PBKDF2"},
	"crypto/mlkem.GenerateKey768":                   {"2.16.840.1.101.3.4.4.2", "NIST CSOR id-ml-kem-768 (FIPS 203)"},
	"crypto/mlkem.GenerateKey1024":                  {"2.16.840.1.101.3.4.4.3", "NIST CSOR id-ml-kem-1024 (FIPS 203)"},
	"crypto/mlkem.NewEncapsulationKey768":           {"2.16.840.1.101.3.4.4.2", "NIST CSOR id-ml-kem-768 (FIPS 203)"},
	"crypto/mlkem.NewEncapsulationKey1024":          {"2.16.840.1.101.3.4.4.3", "NIST CSOR id-ml-kem-1024 (FIPS 203)"},
	"crypto/mldsa.MLDSA44":                          {"2.16.840.1.101.3.4.3.17", "NIST CSOR id-ml-dsa-44 (FIPS 204)"},
	"crypto/mldsa.MLDSA65":                          {"2.16.840.1.101.3.4.3.18", "NIST CSOR id-ml-dsa-65 (FIPS 204)"},
	"crypto/mldsa.MLDSA87":                          {"2.16.840.1.101.3.4.3.19", "NIST CSOR id-ml-dsa-87 (FIPS 204)"},
	"crypto/rc4.NewCipher":                          {"1.2.840.113549.3.4", "RSA Data Security rc4, carried as rc4 by RFC 3370 section 5.2"},
	"golang.org/x/crypto/pbkdf2.Key":                {"1.2.840.113549.1.5.12", "RFC 8018 section A.2, id-PBKDF2"},
	"golang.org/x/crypto/curve25519.X25519":         {"1.3.101.110", "RFC 8410 section 3, id-X25519"},
	"crypto/sha256.New224":                          {"2.16.840.1.101.3.4.2.4", "NIST CSOR hashAlgs, sha-224"},
	"crypto/sha256.Sum224":                          {"2.16.840.1.101.3.4.2.4", "NIST CSOR hashAlgs, sha-224"},
	"crypto/sha512.New":                             {"2.16.840.1.101.3.4.2.3", "NIST CSOR hashAlgs, sha-512"},
	"crypto/sha512.New384":                          {"2.16.840.1.101.3.4.2.2", "NIST CSOR hashAlgs, sha-384"},
	"crypto/sha512.Sum384":                          {"2.16.840.1.101.3.4.2.2", "NIST CSOR hashAlgs, sha-384"},
	"crypto/sha512.New512_224":                      {"2.16.840.1.101.3.4.2.5", "NIST CSOR hashAlgs, sha-512/224"},
	"crypto/sha512.Sum512_224":                      {"2.16.840.1.101.3.4.2.5", "NIST CSOR hashAlgs, sha-512/224"},
	"crypto/sha512.New512_256":                      {"2.16.840.1.101.3.4.2.6", "NIST CSOR hashAlgs, sha-512/256"},
	"crypto/sha512.Sum512_256":                      {"2.16.840.1.101.3.4.2.6", "NIST CSOR hashAlgs, sha-512/256"},
	"crypto/sha3.New224":                            {"2.16.840.1.101.3.4.2.7", "NIST CSOR hashAlgs, sha3-224"},
	"crypto/sha3.Sum224":                            {"2.16.840.1.101.3.4.2.7", "NIST CSOR hashAlgs, sha3-224"},
	"crypto/sha3.New384":                            {"2.16.840.1.101.3.4.2.9", "NIST CSOR hashAlgs, sha3-384"},
	"crypto/sha3.Sum384":                            {"2.16.840.1.101.3.4.2.9", "NIST CSOR hashAlgs, sha3-384"},
	"crypto/sha3.New512":                            {"2.16.840.1.101.3.4.2.10", "NIST CSOR hashAlgs, sha3-512"},
	"crypto/sha3.Sum512":                            {"2.16.840.1.101.3.4.2.10", "NIST CSOR hashAlgs, sha3-512"},
	"crypto/sha3.NewSHAKE128":                       {"2.16.840.1.101.3.4.2.11", "NIST CSOR hashAlgs, SHAKE128"},
	"crypto/sha3.SumSHAKE128":                       {"2.16.840.1.101.3.4.2.11", "NIST CSOR hashAlgs, SHAKE128"},
	"crypto/sha3.NewSHAKE256":                       {"2.16.840.1.101.3.4.2.12", "NIST CSOR hashAlgs, SHAKE256"},
	"crypto/sha3.SumSHAKE256":                       {"2.16.840.1.101.3.4.2.12", "NIST CSOR hashAlgs, SHAKE256"},
	"golang.org/x/crypto/sha3.New224":               {"2.16.840.1.101.3.4.2.7", "NIST CSOR hashAlgs, sha3-224"},
	"golang.org/x/crypto/sha3.Sum224":               {"2.16.840.1.101.3.4.2.7", "NIST CSOR hashAlgs, sha3-224"},
	"golang.org/x/crypto/sha3.New256":               {"2.16.840.1.101.3.4.2.8", "NIST CSOR hashAlgs, sha3-256"},
	"golang.org/x/crypto/sha3.Sum256":               {"2.16.840.1.101.3.4.2.8", "NIST CSOR hashAlgs, sha3-256"},
	"golang.org/x/crypto/sha3.New384":               {"2.16.840.1.101.3.4.2.9", "NIST CSOR hashAlgs, sha3-384"},
	"golang.org/x/crypto/sha3.Sum384":               {"2.16.840.1.101.3.4.2.9", "NIST CSOR hashAlgs, sha3-384"},
	"golang.org/x/crypto/sha3.New512":               {"2.16.840.1.101.3.4.2.10", "NIST CSOR hashAlgs, sha3-512"},
	"golang.org/x/crypto/sha3.Sum512":               {"2.16.840.1.101.3.4.2.10", "NIST CSOR hashAlgs, sha3-512"},
	"golang.org/x/crypto/sha3.NewShake128":          {"2.16.840.1.101.3.4.2.11", "NIST CSOR hashAlgs, SHAKE128"},
	"golang.org/x/crypto/sha3.ShakeSum128":          {"2.16.840.1.101.3.4.2.11", "NIST CSOR hashAlgs, SHAKE128"},
	"golang.org/x/crypto/sha3.NewShake256":          {"2.16.840.1.101.3.4.2.12", "NIST CSOR hashAlgs, SHAKE256"},
	"golang.org/x/crypto/sha3.ShakeSum256":          {"2.16.840.1.101.3.4.2.12", "NIST CSOR hashAlgs, SHAKE256"},
	"golang.org/x/crypto/md4.New":                   {"1.2.840.113549.2.4", "RSA Data Security digestAlgorithm 4, md4 (RFC 1320)"},
	"golang.org/x/crypto/ripemd160.New":             {"1.3.36.3.2.1", "TeleTrusT algorithm arc, ripemd160"},
	"crypto/des.NewTripleDESCipher":                 {"1.2.840.113549.3.7", "RFC 8018 appendix B.2.2, des-EDE3-CBC"},
	"golang.org/x/crypto/chacha20poly1305.New":      {"1.2.840.113549.1.9.16.3.18", "RFC 8103 section 2, id-alg-AEADChaCha20Poly1305"},
	"crypto/rsa.SignPKCS1v15":                       {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.SignPSS":                            {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.Sign":                               {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.VerifyPKCS1v15":                     {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.VerifyPSS":                          {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.EncryptOAEP":                        {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.EncryptOAEPWithOptions":             {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.EncryptPKCS1v15":                    {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.DecryptOAEP":                        {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.DecryptPKCS1v15":                    {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.DecryptPKCS1v15SessionKey":          {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/rsa.Decrypt":                            {"2.5.8.1.1", "X.500 id-ea-rsa, as crypto/rsa.GenerateKey"},
	"crypto/ecdsa.Sign":                             {"1.2.840.10045.2.1", "RFC 5480 section 2.1.1, id-ecPublicKey"},
	"crypto/ecdsa.Verify":                           {"1.2.840.10045.2.1", "RFC 5480 section 2.1.1, id-ecPublicKey"},
	"crypto/ecdsa.VerifyASN1":                       {"1.2.840.10045.2.1", "RFC 5480 section 2.1.1, id-ecPublicKey"},
	"crypto/ecdsa.ParseRawPrivateKey":               {"1.2.840.10045.2.1", "RFC 5480 section 2.1.1, id-ecPublicKey"},
	"crypto/ecdsa.ParseUncompressedPublicKey":       {"1.2.840.10045.2.1", "RFC 5480 section 2.1.1, id-ecPublicKey"},
	"crypto/ed25519.GenerateKey":                    {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"crypto/ed25519.NewKeyFromSeed":                 {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"crypto/ed25519.Verify":                         {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"crypto/ed25519.VerifyWithOptions":              {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"golang.org/x/crypto/ed25519.GenerateKey":       {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"golang.org/x/crypto/ed25519.NewKeyFromSeed":    {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"golang.org/x/crypto/ed25519.Sign":              {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"golang.org/x/crypto/ed25519.Verify":            {"1.3.101.112", "RFC 8410 section 3, id-Ed25519"},
	"crypto/dsa.GenerateKey":                        {"1.2.840.10040.4.1", "RFC 3279 section 2.3.2, id-dsa"},
	"crypto/dsa.Sign":                               {"1.2.840.10040.4.1", "RFC 3279 section 2.3.2, id-dsa"},
	"crypto/dsa.Verify":                             {"1.2.840.10040.4.1", "RFC 3279 section 2.3.2, id-dsa"},
	"crypto/mlkem.NewDecapsulationKey768":           {"2.16.840.1.101.3.4.4.2", "NIST CSOR id-alg-ml-kem (FIPS 203)"},
	"crypto/mlkem.EncapsulationKey768.Encapsulate":  {"2.16.840.1.101.3.4.4.2", "NIST CSOR id-alg-ml-kem (FIPS 203)"},
	"crypto/mlkem.DecapsulationKey768.Decapsulate":  {"2.16.840.1.101.3.4.4.2", "NIST CSOR id-alg-ml-kem (FIPS 203)"},
	"crypto/mlkem.NewDecapsulationKey1024":          {"2.16.840.1.101.3.4.4.3", "NIST CSOR id-alg-ml-kem (FIPS 203)"},
	"crypto/mlkem.EncapsulationKey1024.Encapsulate": {"2.16.840.1.101.3.4.4.3", "NIST CSOR id-alg-ml-kem (FIPS 203)"},
	"crypto/mlkem.DecapsulationKey1024.Decapsulate": {"2.16.840.1.101.3.4.4.3", "NIST CSOR id-alg-ml-kem (FIPS 203)"},
	"golang.org/x/crypto/scrypt.Key":                {"1.3.6.1.4.1.11591.4.11", "RFC 7914 section 7, id-scrypt"},
	"golang.org/x/crypto/curve25519.ScalarMult":     {"1.3.101.110", "RFC 8410 section 3, id-X25519"},
	"golang.org/x/crypto/curve25519.ScalarBaseMult": {"1.3.101.110", "RFC 8410 section 3, id-X25519"},
}

// registryOIDsNoFixedOID lists the rows whose algorithm the registries only
// identify per hash or per parameter set. Their catalog OID must stay empty
// so no value is guessed; the resolution tables below carry the registered
// values for the choices a call can state.
var registryOIDsNoFixedOID = map[string]oidExpectation{
	"crypto/hmac.New":                                   {"", "RFC 4231 assigns one OID per underlying hash, which only the call states"},
	"crypto/mldsa.GenerateKey":                          {"", "NIST CSOR (FIPS 204) assigns one OID per parameter set, which only the call states"},
	"crypto/mldsa.NewPrivateKey":                        {"", "NIST CSOR (FIPS 204) assigns one OID per parameter set, which only the call states"},
	"crypto/mldsa.NewPublicKey":                         {"", "NIST CSOR (FIPS 204) assigns one OID per parameter set, which only the call states"},
	"crypto/mldsa.Verify":                               {"", "NIST CSOR (FIPS 204) assigns one OID per parameter set; the key hides it"},
	"crypto/mldsa.Sign":                                 {"", "NIST CSOR (FIPS 204) assigns one OID per parameter set; the key hides it"},
	"crypto/mldsa.SignDeterministic":                    {"", "NIST CSOR (FIPS 204) assigns one OID per parameter set; the key hides it"},
	"crypto/rand.Read":                                  {"", "no OID is assigned for a random bit source"},
	"crypto/x509.ParseCertificate":                      {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.ParsePKCS1PrivateKey":                  {"", "a PKCS#1 private key is an object, not an algorithm"},
	"crypto/x509.ParseCertificates":                     {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.Verify":                                {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.VerifyHostname":                        {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.CheckSignature":                        {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.CheckSignatureFrom":                    {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.AppendCertsFromPEM":                    {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.AddCert":                               {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.AddCertWithConstraint":                 {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.SystemCertPool":                        {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.SetFallbackRoots":                      {"", "an X.509 certificate is an object, not an algorithm"},
	"crypto/x509.ParseCertificateRequest":               {"", "an X.509 certificate request is an object, not an algorithm"},
	"crypto/x509.CertificateRequest.CheckSignature":     {"", "an X.509 certificate request is an object, not an algorithm"},
	"crypto/x509.CreateRevocationList":                  {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.CreateCRL":                             {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.ParseRevocationList":                   {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.ParseCRL":                              {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.ParseDERCRL":                           {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.RevocationList.CheckSignatureFrom":     {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.CheckCRLSignature":                     {"", "a revocation list is an object, not an algorithm"},
	"crypto/x509.ParsePKCS8PrivateKey":                  {"", "a PKCS#8 private key is an object, not an algorithm"},
	"crypto/x509.ParseECPrivateKey":                     {"", "an EC private key is an object, not an algorithm"},
	"crypto/x509.ParsePKCS1PublicKey":                   {"", "a PKCS#1 public key is an object, not an algorithm"},
	"crypto/x509.ParsePKIXPublicKey":                    {"", "a PKIX public key is an object, not an algorithm"},
	"crypto/x509.MarshalPKCS1PrivateKey":                {"", "a PKCS#1 private key is an object, not an algorithm"},
	"crypto/x509.MarshalPKCS8PrivateKey":                {"", "a PKCS#8 private key is an object, not an algorithm"},
	"crypto/x509.MarshalECPrivateKey":                   {"", "an EC private key is an object, not an algorithm"},
	"crypto/x509.MarshalPKCS1PublicKey":                 {"", "a PKCS#1 public key is an object, not an algorithm"},
	"crypto/x509.MarshalPKIXPublicKey":                  {"", "a PKIX public key is an object, not an algorithm"},
	"crypto/x509.EncryptPEMBlock":                       {"", "the call selects the cipher (RFC 1423)"},
	"crypto/x509.DecryptPEMBlock":                       {"", "the call selects the cipher (RFC 1423)"},
	"crypto/tls.LoadX509KeyPair":                        {"", "a protocol record, not an algorithm"},
	"crypto/hkdf.Extract":                               {"", "RFC 8619 assigns one OID per hash, which only the call states"},
	"crypto/hkdf.Expand":                                {"", "RFC 8619 assigns one OID per hash, which only the call states"},
	"crypto/hpke.NewSender":                             {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.Seal":                                  {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.NewRecipient":                          {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.Open":                                  {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.MLKEM768X25519":                        {"", "a hybrid KEM with no registered object identifier"},
	"crypto/hpke.MLKEM768P256":                          {"", "a hybrid KEM with no registered object identifier"},
	"crypto/hpke.MLKEM1024P384":                         {"", "a hybrid KEM with no registered object identifier"},
	"crypto/x509.CreateCertificate":                     {"", "a certificate-issuing call; the signing key names the algorithm"},
	"crypto/x509.CreateCertificateRequest":              {"", "a certificate request; the signing key names the algorithm"},
	"crypto/hkdf.Key":                                   {"", "RFC 5869 assigns no OID to HKDF itself"},
	"golang.org/x/crypto/chacha20poly1305.NewX":         {"", "no OID is registered for XChaCha20-Poly1305"},
	"crypto/hpke.GenerateKey":                           {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.DeriveKeyPair":                         {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.NewPrivateKey":                         {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/hpke.NewPublicKey":                          {"", "HPKE has no object identifier (RFC 9180)"},
	"crypto/rand.Int":                                   {"", "no OID is assigned for a random bit source"},
	"crypto/rand.Prime":                                 {"", "no OID is assigned for a random bit source"},
	"crypto/rand.Text":                                  {"", "no OID is assigned for a random bit source"},
	"golang.org/x/crypto/hkdf.New":                      {"", "RFC 8619 assigns one OID per hash, which only the call states"},
	"golang.org/x/crypto/hkdf.Extract":                  {"", "RFC 8619 assigns one OID per hash, which only the call states"},
	"golang.org/x/crypto/hkdf.Expand":                   {"", "RFC 8619 assigns one OID per hash, which only the call states"},
	"golang.org/x/crypto/argon2.IDKey":                  {"", "RFC 9106 assigns no OID to Argon2"},
	"golang.org/x/crypto/argon2.Key":                    {"", "RFC 9106 assigns no OID to Argon2"},
	"golang.org/x/crypto/bcrypt.GenerateFromPassword":   {"", "no OID is registered for bcrypt"},
	"golang.org/x/crypto/bcrypt.CompareHashAndPassword": {"", "no OID is registered for bcrypt"},
	"crypto/tls.Dial":                                   {"", "a protocol record, not an algorithm"},
	"crypto/tls.DialWithDialer":                         {"", "a protocol record, not an algorithm"},
	"crypto/tls.DialContext":                            {"", "a protocol record, not an algorithm"},
	"crypto/tls.Client":                                 {"", "a protocol record, not an algorithm"},
	"crypto/tls.QUICClient":                             {"", "a protocol record, not an algorithm"},
	"crypto/tls.Listen":                                 {"", "a protocol record, not an algorithm"},
	"crypto/tls.NewListener":                            {"", "a protocol record, not an algorithm"},
	"crypto/tls.Server":                                 {"", "a protocol record, not an algorithm"},
	"crypto/tls.QUICServer":                             {"", "a protocol record, not an algorithm"},
	"net/http.ListenAndServeTLS":                        {"", "a protocol record, not an algorithm"},
	"net/http.ServeTLS":                                 {"", "a protocol record, not an algorithm"},
	"crypto/tls.Handshake":                              {"", "a protocol record, not an algorithm"},
	"crypto/tls.HandshakeContext":                       {"", "a protocol record, not an algorithm"},
	"crypto/tls.Read":                                   {"", "a protocol record, not an algorithm"},
	"crypto/tls.Write":                                  {"", "a protocol record, not an algorithm"},
	"crypto/tls.Start":                                  {"", "a protocol record, not an algorithm"},
	"crypto/tls.HandleData":                             {"", "a protocol record, not an algorithm"},
	"crypto/tls.NextEvent":                              {"", "a protocol record, not an algorithm"},
	"crypto/tls.SetTransportParameters":                 {"", "a protocol record, not an algorithm"},
	"crypto/tls.SendSessionTicket":                      {"", "a protocol record, not an algorithm"},
	"crypto/tls.StoreSession":                           {"", "a protocol record, not an algorithm"},
	"crypto/tls.NewResumptionState":                     {"", "a protocol record, not an algorithm"},
	"crypto/tls.ResumptionState":                        {"", "a protocol record, not an algorithm"},
	"crypto/tls.Bytes":                                  {"", "a protocol record, not an algorithm"},
	"crypto/tls.VerifyHostname":                         {"", "a protocol record, not an algorithm"},
	"crypto/tls.ParseSessionState":                      {"", "a protocol record, not an algorithm"},
	"crypto/tls.EncryptTicket":                          {"", "a protocol record, not an algorithm"},
	"crypto/tls.DecryptTicket":                          {"", "a protocol record, not an algorithm"},
	"crypto/tls.ExportKeyingMaterial":                   {"", "a protocol record, not an algorithm"},
	"crypto/tls.X509KeyPair":                            {"", "a protocol record, not an algorithm"},
	"crypto/tls.Clone":                                  {"", "a protocol record, not an algorithm"},
	"crypto/tls.BuildNameToCertificate":                 {"", "a protocol record, not an algorithm"},
	"crypto/tls.NewLRUClientSessionCache":               {"", "a protocol record, not an algorithm"},
	"crypto/tls.SetSessionTicketKeys":                   {"", "a protocol record, not an algorithm"},
}

func TestCryptoOIDsMatchRegistry(t *testing.T) {
	for symbol, class := range cryptoSymbolCatalog {
		if want, ok := registryOIDs[symbol]; ok {
			if class.oid != want.oid {
				t.Errorf("%s carries OID %q, registry says %q (%s)", symbol, class.oid, want.oid, want.source)
			}
			continue
		}
		if want, ok := registryOIDsNoFixedOID[symbol]; ok {
			if class.oid != want.oid {
				t.Errorf("%s carries OID %q, but %s", symbol, class.oid, want.source)
			}
			continue
		}
		t.Errorf("catalog row %q is not in the registry lists of this test; add it with its source", symbol)
	}
	for symbol := range registryOIDs {
		if _, ok := cryptoSymbolCatalog[symbol]; !ok {
			t.Errorf("registry list names %q, which the catalog no longer has; drop the row", symbol)
		}
	}
	for symbol := range registryOIDsNoFixedOID {
		if _, ok := cryptoSymbolCatalog[symbol]; !ok {
			t.Errorf("no-fixed-OID list names %q, which the catalog no longer has; drop the row", symbol)
		}
	}
}

// TestHMACHashClassesMatchRegistry and TestMLDSAParameterSetsMatchRegistry
// hold the argument-driven tables to the registered HMAC and ML-DSA values.
func TestHMACHashClassesMatchRegistry(t *testing.T) {
	want := map[string]oidExpectation{
		"crypto/md5.New":           {"1.2.840.113549.2.6", "RSA Data Security digestAlgorithm 6, hmacWithMD5 (1.2.840.113549.2.6)"},
		"crypto/sha1.New":          {"1.2.840.113549.2.7", "RFC 8018 appendix B.1.1, hmacWithSHA1"},
		"crypto/sha256.New224":     {"1.2.840.113549.2.8", "RFC 4231 section 3.1, id-hmacWithSHA224"},
		"crypto/sha256.New":        {"1.2.840.113549.2.9", "RFC 4231 section 3.1, id-hmacWithSHA256"},
		"crypto/sha512.New384":     {"1.2.840.113549.2.10", "RFC 4231 section 3.1, id-hmacWithSHA384"},
		"crypto/sha512.New":        {"1.2.840.113549.2.11", "RFC 4231 section 3.1, id-hmacWithSHA512"},
		"crypto/sha512.New512_224": {"1.2.840.113549.2.12", "RFC 8018 appendix B.1.2, hmacWithSHA512-224"},
		"crypto/sha512.New512_256": {"1.2.840.113549.2.13", "RFC 8018 appendix B.1.2, hmacWithSHA512-256"},
	}
	for symbol, expectation := range want {
		entry, ok := hmacHashClasses[symbol]
		if !ok {
			t.Errorf("hmacHashClasses has no row for %s; a hash constructor the registries give an HMAC OID must be listed", symbol)
			continue
		}
		if entry.oid != expectation.oid {
			t.Errorf("hmacHashClasses[%s] carries OID %q, registry says %q (%s)", symbol, entry.oid, expectation.oid, expectation.source)
		}
	}
	if len(hmacHashClasses) != len(want) {
		t.Errorf("hmacHashClasses has %d rows, registry list has %d; a new row needs a source here", len(hmacHashClasses), len(want))
	}
}

func TestMLDSAParameterSetsMatchRegistry(t *testing.T) {
	want := map[string]oidExpectation{
		"crypto/mldsa.MLDSA44": {"2.16.840.1.101.3.4.3.17", "NIST CSOR id-ml-dsa-44 (FIPS 204)"},
		"crypto/mldsa.MLDSA65": {"2.16.840.1.101.3.4.3.18", "NIST CSOR id-ml-dsa-65 (FIPS 204)"},
		"crypto/mldsa.MLDSA87": {"2.16.840.1.101.3.4.3.19", "NIST CSOR id-ml-dsa-87 (FIPS 204)"},
	}
	for symbol, expectation := range want {
		entry, ok := mldsaParameterSets[symbol]
		if !ok {
			t.Errorf("mldsaParameterSets has no row for %s", symbol)
			continue
		}
		if entry.oid != expectation.oid {
			t.Errorf("mldsaParameterSets[%s] carries OID %q, registry says %q (%s)", symbol, entry.oid, expectation.oid, expectation.source)
		}
	}
	if len(mldsaParameterSets) != len(want) {
		t.Errorf("mldsaParameterSets has %d rows, registry list has %d", len(mldsaParameterSets), len(want))
	}
}

// TestCurveOIDsMatchRegistry holds the curve table to the registered values.
func TestCurveOIDsMatchRegistry(t *testing.T) {
	want := map[string]string{
		// SEC 2 section 2.3.2 (secp224r1), carried by RFC 5480.
		"P-224": "1.3.132.0.33",
		// RFC 5480 section 2.1.1.1.
		"P-256": "1.2.840.10045.3.1.7",
		"P-384": "1.3.132.0.34",
		"P-521": "1.3.132.0.35",
		// RFC 8410 section 3.
		"X25519": "1.3.101.110",
	}
	if len(want) != len(cryptoCurves) {
		t.Fatalf("curve table %v, registry list %v", cryptoCurves, want)
	}
	for curve, oid := range want {
		if cryptoCurves[curve] != oid {
			t.Errorf("%s carries OID %q, want %q", curve, cryptoCurves[curve], oid)
		}
	}
}
