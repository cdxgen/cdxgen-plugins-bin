package analyzer

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
)

type cryptoClassification struct {
	assetType string
	name      string
	// symbol names the use when the syntax node is not a name.
	symbol          string
	primitive       string
	strength        string
	standard        string
	oid             string
	operationType   string
	materialType    string
	protocolType    string
	protocolName    string
	protocolVersion string
	ruleID          string
	severity        string
	summary         string
	recommendation  string
	// properties are what the call proves beyond the algorithm: curve,
	// keySize, parameterSet, signerKeyType, isCA, signatureAlgorithm, cipher.
	properties map[string]string
	argument   model.AlgorithmArgument
}

var cryptoImportFamilies = map[string]string{
	"crypto/aes":                     "symmetric",
	"crypto/cipher":                  "cipher-mode",
	"crypto/des":                     "symmetric-legacy",
	"crypto/dsa":                     "signature-legacy",
	"crypto/ecdh":                    "key-agreement",
	"crypto/ecdsa":                   "signature",
	"crypto/ed25519":                 "signature",
	"crypto/elliptic":                "curve",
	"crypto/hkdf":                    "kdf",
	"crypto/hmac":                    "mac",
	"crypto/md5":                     "hash-legacy",
	"crypto/mldsa":                   "signature-post-quantum",
	"crypto/mlkem":                   "key-encapsulation-post-quantum",
	"crypto/pbkdf2":                  "kdf",
	"crypto/hpke":                    "pke",
	"crypto/rand":                    "random",
	"crypto/rc4":                     "stream-cipher-legacy",
	"crypto/rsa":                     "public-key",
	"crypto/sha1":                    "hash-legacy",
	"crypto/sha256":                  "hash",
	"crypto/sha3":                    "hash",
	"crypto/sha512":                  "hash",
	"crypto/subtle":                  "constant-time",
	"crypto/tls":                     "protocol",
	"crypto/x509":                    "certificate",
	"encoding/pem":                   "crypto-material",
	"golang.org/x/crypto/pbkdf2":     "kdf",
	"golang.org/x/crypto/curve25519": "key-agreement",
}

// cryptoSymbolCatalog classifies one stdlib symbol. Every OID in the table
// is a registered assignment, cited per row in the registry list at the top
// of crypto_oid_test.go: an algorithm the registries only identify per hash
// or per parameter set (HMAC, the constructors of crypto/mldsa) carries no
// OID here and takes one, when the code states the choice, from
// hmacHashClasses and mldsaParameterSets.
var cryptoSymbolCatalog = map[string]cryptoClassification{
	"crypto/md5.New":                   {assetType: "algorithm", name: "md5", primitive: "hash", strength: "weak", oid: "1.2.840.113549.2.5", operationType: "hash", ruleID: "GOLEM-CRYPTO-WEAK-MD5", severity: "high", summary: "MD5 cryptographic primitive detected.", recommendation: "Use SHA-256 or stronger unless this is explicitly non-security checksum logic."},
	"crypto/md5.Sum":                   {assetType: "algorithm", name: "md5", primitive: "hash", strength: "weak", oid: "1.2.840.113549.2.5", operationType: "hash", ruleID: "GOLEM-CRYPTO-WEAK-MD5", severity: "high", summary: "MD5 cryptographic primitive detected.", recommendation: "Use SHA-256 or stronger unless this is explicitly non-security checksum logic."},
	"crypto/sha1.New":                  {assetType: "algorithm", name: "sha-1", primitive: "hash", strength: "weak", oid: "1.3.14.3.2.26", operationType: "hash", ruleID: "GOLEM-CRYPTO-WEAK-SHA1", severity: "high", summary: "SHA-1 cryptographic primitive detected.", recommendation: "Use SHA-256 or stronger unless compatibility requires SHA-1."},
	"crypto/sha1.Sum":                  {assetType: "algorithm", name: "sha-1", primitive: "hash", strength: "weak", oid: "1.3.14.3.2.26", operationType: "hash", ruleID: "GOLEM-CRYPTO-WEAK-SHA1", severity: "high", summary: "SHA-1 cryptographic primitive detected.", recommendation: "Use SHA-256 or stronger unless compatibility requires SHA-1."},
	"crypto/sha256.New":                {assetType: "algorithm", name: "sha-256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.1", operationType: "hash"},
	"crypto/sha256.Sum256":             {assetType: "algorithm", name: "sha-256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.1", operationType: "hash"},
	"crypto/sha512.Sum512":             {assetType: "algorithm", name: "sha-512", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.3", operationType: "hash"},
	"crypto/aes.NewCipher":             {assetType: "algorithm", name: "aes", primitive: "block-cipher", strength: "strong", standard: "FIPS 197", oid: "2.16.840.1.101.3.4.1", operationType: "encrypt/decrypt"},
	"crypto/des.NewCipher":             {assetType: "algorithm", name: "des", primitive: "block-cipher", strength: "weak", oid: "1.3.36.3.1.1", operationType: "encrypt/decrypt", ruleID: "GOLEM-CRYPTO-WEAK-DES", severity: "high", summary: "DES cryptographic primitive detected.", recommendation: "Use AES-GCM or another modern authenticated encryption mode."},
	"crypto/rsa.GenerateKey":           {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "key-generation", materialType: "private-key"},
	"crypto/rsa.GenerateMultiPrimeKey": {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "key-generation", materialType: "private-key"},
	"crypto/ed25519.Sign":              {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "sign", materialType: "private-key"},
	"crypto/hmac.New":                  {assetType: "algorithm", name: "HMAC", primitive: "mac", strength: "strong", operationType: "mac"},
	"crypto/rand.Read":                 {assetType: "algorithm", name: "CSPRNG", primitive: "drbg", strength: "strong", operationType: "random"},
	"crypto/x509.ParseCertificate":     {assetType: "certificate", name: "X.509 certificate", operationType: "parse", materialType: "public-key"},
	"crypto/x509.ParsePKCS1PrivateKey": {assetType: "related-crypto-material", name: "PKCS#1 private key", operationType: "parse", materialType: "private-key"},
	"crypto/tls.LoadX509KeyPair":       {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "load-certificate-key-pair", materialType: "private-key"},
	"crypto/sha3.New256":               {assetType: "algorithm", name: "sha3-256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.8", operationType: "hash"},
	"crypto/sha3.Sum256":               {assetType: "algorithm", name: "sha3-256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.8", operationType: "hash"},
	// ECDSA signs the digest the caller hashed, so the signature-operation
	// row carries the EC key OID rather than an ecdsa-with-SHA* OID that
	// would claim a hash the code never named.
	"crypto/ecdsa.SignASN1":    {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "sign", materialType: "private-key"},
	"crypto/ecdsa.GenerateKey": {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "key-generation", materialType: "private-key"},
	// The ecdh curve constructors name the algorithm and hold no key; the
	// methods of the curve and of the key make the material.
	"crypto/ecdh.X25519":                   {assetType: "algorithm", name: "curveX25519", primitive: "key-agree", strength: "strong", oid: "1.3.101.110", operationType: "parameter-set", properties: map[string]string{"curve": "X25519", "curveOid": "1.3.101.110"}},
	"crypto/ecdh.P256":                     {assetType: "algorithm", name: "ECDH-P256", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "parameter-set", properties: map[string]string{"curve": "P-256", "curveOid": "1.2.840.10045.3.1.7"}},
	"crypto/ecdh.P384":                     {assetType: "algorithm", name: "ECDH-P384", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "parameter-set", properties: map[string]string{"curve": "P-384", "curveOid": "1.3.132.0.34"}},
	"crypto/ecdh.P521":                     {assetType: "algorithm", name: "ECDH-P521", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "parameter-set", properties: map[string]string{"curve": "P-521", "curveOid": "1.3.132.0.35"}},
	"crypto/ecdh.GenerateKey":              {assetType: "algorithm", name: "ECDH", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "key-generation", materialType: "private-key"},
	"crypto/ecdh.NewPrivateKey":            {assetType: "algorithm", name: "ECDH", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "parse", materialType: "private-key"},
	"crypto/ecdh.NewPublicKey":             {assetType: "algorithm", name: "ECDH", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "parse", materialType: "public-key"},
	"crypto/ecdh.ECDH":                     {assetType: "algorithm", name: "ECDH", primitive: "key-agree", strength: "strong", oid: "1.3.132.1.12", operationType: "key-agreement", materialType: "shared-secret"},
	"crypto/x509.CreateCertificate":        {assetType: "certificate", name: "X.509 certificate", operationType: "issue-certificate", materialType: "public-key"},
	"crypto/x509.CreateCertificateRequest": {assetType: "certificate", name: "X.509 certificate", operationType: "request-certificate", materialType: "public-key"},
	"crypto/hkdf.Key":                      {assetType: "algorithm", name: "HKDF", primitive: "kdf", strength: "strong", standard: "RFC 5869", operationType: "key-derivation", materialType: "key"},
	"crypto/hkdf.Extract":                  {assetType: "algorithm", name: "HKDF", primitive: "kdf", strength: "strong", standard: "RFC 5869", operationType: "key-derivation", materialType: "key"},
	"crypto/hkdf.Expand":                   {assetType: "algorithm", name: "HKDF", primitive: "kdf", strength: "strong", standard: "RFC 5869", operationType: "key-derivation", materialType: "key"},
	"crypto/hpke.NewSender":                {assetType: "algorithm", name: "HPKE", primitive: "pke", strength: "strong", standard: "RFC 9180", operationType: "encapsulate", materialType: "public-key"},
	"crypto/hpke.Seal":                     {assetType: "algorithm", name: "HPKE", primitive: "pke", strength: "strong", standard: "RFC 9180", operationType: "encrypt", materialType: "public-key"},
	"crypto/hpke.NewRecipient":             {assetType: "algorithm", name: "HPKE", primitive: "pke", strength: "strong", standard: "RFC 9180", operationType: "decapsulate", materialType: "private-key"},
	"crypto/hpke.Open":                     {assetType: "algorithm", name: "HPKE", primitive: "pke", strength: "strong", standard: "RFC 9180", operationType: "decrypt", materialType: "private-key"},
	"crypto/hpke.DHKEM":                    {assetType: "algorithm", name: "ECDH", primitive: "kem", strength: "strong", standard: "RFC 9180", oid: "1.3.132.1.12", operationType: "parameter-set"},
	"crypto/hpke.MLKEM768":                 {assetType: "algorithm", name: "ML-KEM-768", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.2", operationType: "parameter-set"},
	"crypto/hpke.MLKEM1024":                {assetType: "algorithm", name: "ML-KEM-1024", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.3", operationType: "parameter-set"},
	"crypto/hpke.MLKEM768X25519":           {assetType: "algorithm", name: "MLKEM768-X25519", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "parameter-set"},
	"crypto/hpke.MLKEM768P256":             {assetType: "algorithm", name: "MLKEM768-P256", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "parameter-set"},
	"crypto/hpke.MLKEM1024P384":            {assetType: "algorithm", name: "MLKEM1024-P384", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "parameter-set"},
	"crypto/hpke.HKDFSHA256":               {assetType: "algorithm", name: "HKDF-SHA256", primitive: "kdf", strength: "strong", standard: "RFC 9180", oid: "1.2.840.113549.1.9.16.3.28", operationType: "parameter-set"},
	"crypto/hpke.HKDFSHA384":               {assetType: "algorithm", name: "HKDF-SHA384", primitive: "kdf", strength: "strong", standard: "RFC 9180", oid: "1.2.840.113549.1.9.16.3.29", operationType: "parameter-set"},
	"crypto/hpke.HKDFSHA512":               {assetType: "algorithm", name: "HKDF-SHA512", primitive: "kdf", strength: "strong", standard: "RFC 9180", oid: "1.2.840.113549.1.9.16.3.30", operationType: "parameter-set"},
	"crypto/hpke.SHAKE128":                 {assetType: "algorithm", name: "SHAKE128", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.11", operationType: "parameter-set"},
	"crypto/hpke.SHAKE256":                 {assetType: "algorithm", name: "SHAKE256", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.12", operationType: "parameter-set"},
	"crypto/hpke.AES128GCM":                {assetType: "algorithm", name: "AES-128-GCM", primitive: "ae", strength: "strong", standard: "FIPS 197", oid: "2.16.840.1.101.3.4.1.6", operationType: "parameter-set"},
	"crypto/hpke.AES256GCM":                {assetType: "algorithm", name: "AES-256-GCM", primitive: "ae", strength: "strong", standard: "FIPS 197", oid: "2.16.840.1.101.3.4.1.46", operationType: "parameter-set"},
	"crypto/hpke.ChaCha20Poly1305":         {assetType: "algorithm", name: "ChaCha20-Poly1305", primitive: "ae", strength: "strong", standard: "RFC 8439", oid: "1.2.840.113549.1.9.16.3.18", operationType: "parameter-set"},
	"crypto/pbkdf2.Key":                    {assetType: "algorithm", name: "PBKDF2", primitive: "kdf", strength: "acceptable", oid: "1.2.840.113549.1.5.12", operationType: "key-derivation", materialType: "key"},
	// crypto/x509: only the functions and methods that work on a certificate
	// make a certificate asset. A certificate request counts as one: it states
	// the subject and the public key of the certificate it asks for. A
	// revocation list does not, so its rows name an operation; the calls that
	// also take the issuer's certificate add its use in revocationVariants. A
	// row names the receiver type when types share a method name.
	"crypto/x509.ParseCertificates":                 {assetType: "certificate", name: "X.509 certificate", operationType: "parse", materialType: "public-key"},
	"crypto/x509.Verify":                            {assetType: "certificate", name: "X.509 certificate", operationType: "verify", materialType: "public-key"},
	"crypto/x509.VerifyHostname":                    {assetType: "certificate", name: "X.509 certificate", operationType: "verify"},
	"crypto/x509.CheckSignature":                    {assetType: "certificate", name: "X.509 certificate", operationType: "verify", materialType: "public-key"},
	"crypto/x509.CheckSignatureFrom":                {assetType: "certificate", name: "X.509 certificate", operationType: "verify", materialType: "public-key"},
	"crypto/x509.AppendCertsFromPEM":                {assetType: "certificate", name: "X.509 certificate", operationType: "parse", materialType: "public-key"},
	"crypto/x509.AddCert":                           {assetType: "certificate", name: "X.509 certificate", operationType: "use", materialType: "public-key"},
	"crypto/x509.AddCertWithConstraint":             {assetType: "certificate", name: "X.509 certificate", operationType: "use", materialType: "public-key"},
	"crypto/x509.SystemCertPool":                    {assetType: "certificate", name: "X.509 certificate", operationType: "use", materialType: "public-key"},
	"crypto/x509.SetFallbackRoots":                  {assetType: "certificate", name: "X.509 certificate", operationType: "use", materialType: "public-key"},
	"crypto/x509.ParseCertificateRequest":           {assetType: "certificate", name: "X.509 certificate", operationType: "parse", materialType: "public-key"},
	"crypto/x509.CertificateRequest.CheckSignature": {assetType: "certificate", name: "X.509 certificate", operationType: "verify", materialType: "public-key"},
	"crypto/x509.CreateRevocationList":              {name: "X.509 revocation list", operationType: "sign", materialType: "private-key"},
	"crypto/x509.CreateCRL":                         {name: "X.509 revocation list", operationType: "sign", materialType: "private-key"},
	"crypto/x509.ParseRevocationList":               {name: "X.509 revocation list", operationType: "parse"},
	"crypto/x509.ParseCRL":                          {name: "X.509 revocation list", operationType: "parse"},
	"crypto/x509.ParseDERCRL":                       {name: "X.509 revocation list", operationType: "parse"},
	"crypto/x509.RevocationList.CheckSignatureFrom": {name: "X.509 revocation list", operationType: "verify"},
	"crypto/x509.CheckCRLSignature":                 {name: "X.509 revocation list", operationType: "verify"},
	"crypto/x509.ParsePKCS8PrivateKey":              {assetType: "related-crypto-material", name: "PKCS#8 private key", operationType: "parse", materialType: "private-key"},
	"crypto/x509.ParseECPrivateKey":                 {assetType: "related-crypto-material", name: "EC private key", operationType: "parse", materialType: "private-key"},
	"crypto/x509.ParsePKCS1PublicKey":               {assetType: "related-crypto-material", name: "PKCS#1 public key", operationType: "parse", materialType: "public-key"},
	"crypto/x509.ParsePKIXPublicKey":                {assetType: "related-crypto-material", name: "PKIX public key", operationType: "parse", materialType: "public-key"},
	"crypto/x509.MarshalPKCS1PrivateKey":            {assetType: "related-crypto-material", name: "PKCS#1 private key", operationType: "use", materialType: "private-key"},
	"crypto/x509.MarshalPKCS8PrivateKey":            {assetType: "related-crypto-material", name: "PKCS#8 private key", operationType: "use", materialType: "private-key"},
	"crypto/x509.MarshalECPrivateKey":               {assetType: "related-crypto-material", name: "EC private key", operationType: "use", materialType: "private-key"},
	"crypto/x509.MarshalPKCS1PublicKey":             {assetType: "related-crypto-material", name: "PKCS#1 public key", operationType: "use", materialType: "public-key"},
	"crypto/x509.MarshalPKIXPublicKey":              {assetType: "related-crypto-material", name: "PKIX public key", operationType: "use", materialType: "public-key"},
	"crypto/x509.EncryptPEMBlock":                   {name: "encrypted PEM block", operationType: "encrypt", materialType: "password"},
	"crypto/x509.DecryptPEMBlock":                   {name: "encrypted PEM block", operationType: "decrypt", materialType: "password"},
	// Post-quantum: crypto/mlkem shipped in Go 1.24, crypto/mldsa in Go 1.27.
	// A CBOM consumer needs these to tell a quantum-ready build from a
	// classical one, so they are catalogued per parameter set.
	"crypto/mlkem.GenerateKey768":          {assetType: "algorithm", name: "ML-KEM-768", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.2", operationType: "key-generation", materialType: "private-key"},
	"crypto/mlkem.GenerateKey1024":         {assetType: "algorithm", name: "ML-KEM-1024", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.3", operationType: "key-generation", materialType: "private-key"},
	"crypto/mlkem.NewEncapsulationKey768":  {assetType: "algorithm", name: "ML-KEM-768", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.2", operationType: "parse", materialType: "public-key"},
	"crypto/mlkem.NewEncapsulationKey1024": {assetType: "algorithm", name: "ML-KEM-1024", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.3", operationType: "parse", materialType: "public-key"},
	// The crypto/mldsa constructors take the parameter set as an argument,
	// so their OID, when the code states one, comes from mldsaParameterSets;
	// with the set unstated the asset stays family-level without an OID,
	// because the registries identify ML-DSA per parameter set only.
	"crypto/mldsa.GenerateKey":              {assetType: "algorithm", name: "ML-DSA", primitive: "signature", strength: "strong", standard: "FIPS 204", operationType: "key-generation", materialType: "private-key"},
	"crypto/mldsa.NewPrivateKey":            {assetType: "related-crypto-material", name: "ML-DSA private key", standard: "FIPS 204", operationType: "parse", materialType: "private-key"},
	"crypto/mldsa.NewPublicKey":             {assetType: "related-crypto-material", name: "ML-DSA public key", standard: "FIPS 204", operationType: "parse", materialType: "public-key"},
	"crypto/mldsa.Verify":                   {assetType: "algorithm", name: "ML-DSA", primitive: "signature", strength: "strong", standard: "FIPS 204", operationType: "verify", materialType: "public-key"},
	"crypto/mldsa.Sign":                     {assetType: "algorithm", name: "ML-DSA", primitive: "signature", strength: "strong", standard: "FIPS 204", operationType: "sign", materialType: "private-key"},
	"crypto/mldsa.SignDeterministic":        {assetType: "algorithm", name: "ML-DSA", primitive: "signature", strength: "strong", standard: "FIPS 204", operationType: "sign", materialType: "private-key"},
	"crypto/mldsa.MLDSA44":                  {assetType: "algorithm", name: "ML-DSA-44", primitive: "signature", strength: "strong", standard: "FIPS 204", oid: "2.16.840.1.101.3.4.3.17", operationType: "parameter-set"},
	"crypto/mldsa.MLDSA65":                  {assetType: "algorithm", name: "ML-DSA-65", primitive: "signature", strength: "strong", standard: "FIPS 204", oid: "2.16.840.1.101.3.4.3.18", operationType: "parameter-set"},
	"crypto/mldsa.MLDSA87":                  {assetType: "algorithm", name: "ML-DSA-87", primitive: "signature", strength: "strong", standard: "FIPS 204", oid: "2.16.840.1.101.3.4.3.19", operationType: "parameter-set"},
	"crypto/rc4.NewCipher":                  {assetType: "algorithm", name: "rc4", primitive: "stream-cipher", strength: "weak", oid: "1.2.840.113549.3.4", operationType: "encrypt/decrypt", ruleID: "GOLEM-CRYPTO-WEAK-RC4", severity: "high", summary: "RC4 cryptographic primitive detected.", recommendation: "Use AES-GCM or ChaCha20-Poly1305 instead."},
	"golang.org/x/crypto/pbkdf2.Key":        {assetType: "algorithm", name: "PBKDF2", primitive: "kdf", strength: "acceptable", oid: "1.2.840.113549.1.5.12", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/curve25519.X25519": {assetType: "algorithm", name: "curveX25519", primitive: "key-agree", strength: "strong", oid: "1.3.101.110", operationType: "key-agreement", materialType: "shared-secret"},
	// The other sizes, modes and operations of the families above.
	"crypto/sha256.New224":                              {assetType: "algorithm", name: "sha-224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.4", operationType: "hash"},
	"crypto/sha256.Sum224":                              {assetType: "algorithm", name: "sha-224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.4", operationType: "hash"},
	"crypto/sha512.New":                                 {assetType: "algorithm", name: "sha-512", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.3", operationType: "hash"},
	"crypto/sha512.New384":                              {assetType: "algorithm", name: "sha-384", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.2", operationType: "hash"},
	"crypto/sha512.Sum384":                              {assetType: "algorithm", name: "sha-384", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.2", operationType: "hash"},
	"crypto/sha512.New512_224":                          {assetType: "algorithm", name: "sha-512/224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.5", operationType: "hash"},
	"crypto/sha512.Sum512_224":                          {assetType: "algorithm", name: "sha-512/224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.5", operationType: "hash"},
	"crypto/sha512.New512_256":                          {assetType: "algorithm", name: "sha-512/256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.6", operationType: "hash"},
	"crypto/sha512.Sum512_256":                          {assetType: "algorithm", name: "sha-512/256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.6", operationType: "hash"},
	"crypto/sha3.New224":                                {assetType: "algorithm", name: "sha3-224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.7", operationType: "hash"},
	"crypto/sha3.Sum224":                                {assetType: "algorithm", name: "sha3-224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.7", operationType: "hash"},
	"crypto/sha3.New384":                                {assetType: "algorithm", name: "sha3-384", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.9", operationType: "hash"},
	"crypto/sha3.Sum384":                                {assetType: "algorithm", name: "sha3-384", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.9", operationType: "hash"},
	"crypto/sha3.New512":                                {assetType: "algorithm", name: "sha3-512", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.10", operationType: "hash"},
	"crypto/sha3.Sum512":                                {assetType: "algorithm", name: "sha3-512", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.10", operationType: "hash"},
	"crypto/sha3.NewSHAKE128":                           {assetType: "algorithm", name: "SHAKE128", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.11", operationType: "hash"},
	"crypto/sha3.SumSHAKE128":                           {assetType: "algorithm", name: "SHAKE128", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.11", operationType: "hash"},
	"crypto/sha3.NewSHAKE256":                           {assetType: "algorithm", name: "SHAKE256", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.12", operationType: "hash"},
	"crypto/sha3.SumSHAKE256":                           {assetType: "algorithm", name: "SHAKE256", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.12", operationType: "hash"},
	"golang.org/x/crypto/sha3.New224":                   {assetType: "algorithm", name: "sha3-224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.7", operationType: "hash"},
	"golang.org/x/crypto/sha3.Sum224":                   {assetType: "algorithm", name: "sha3-224", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.7", operationType: "hash"},
	"golang.org/x/crypto/sha3.New256":                   {assetType: "algorithm", name: "sha3-256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.8", operationType: "hash"},
	"golang.org/x/crypto/sha3.Sum256":                   {assetType: "algorithm", name: "sha3-256", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.8", operationType: "hash"},
	"golang.org/x/crypto/sha3.New384":                   {assetType: "algorithm", name: "sha3-384", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.9", operationType: "hash"},
	"golang.org/x/crypto/sha3.Sum384":                   {assetType: "algorithm", name: "sha3-384", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.9", operationType: "hash"},
	"golang.org/x/crypto/sha3.New512":                   {assetType: "algorithm", name: "sha3-512", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.10", operationType: "hash"},
	"golang.org/x/crypto/sha3.Sum512":                   {assetType: "algorithm", name: "sha3-512", primitive: "hash", strength: "strong", oid: "2.16.840.1.101.3.4.2.10", operationType: "hash"},
	"golang.org/x/crypto/sha3.NewShake128":              {assetType: "algorithm", name: "SHAKE128", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.11", operationType: "hash"},
	"golang.org/x/crypto/sha3.ShakeSum128":              {assetType: "algorithm", name: "SHAKE128", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.11", operationType: "hash"},
	"golang.org/x/crypto/sha3.NewShake256":              {assetType: "algorithm", name: "SHAKE256", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.12", operationType: "hash"},
	"golang.org/x/crypto/sha3.ShakeSum256":              {assetType: "algorithm", name: "SHAKE256", primitive: "xof", strength: "strong", standard: "FIPS 202", oid: "2.16.840.1.101.3.4.2.12", operationType: "hash"},
	"golang.org/x/crypto/md4.New":                       {assetType: "algorithm", name: "md4", primitive: "hash", strength: "weak", oid: "1.2.840.113549.2.4", operationType: "hash"},
	"golang.org/x/crypto/ripemd160.New":                 {assetType: "algorithm", name: "ripemd-160", primitive: "hash", strength: "weak", oid: "1.3.36.3.2.1", operationType: "hash"},
	"crypto/des.NewTripleDESCipher":                     {assetType: "algorithm", name: "3des", primitive: "block-cipher", strength: "weak", oid: "1.2.840.113549.3.7", operationType: "encrypt/decrypt", ruleID: "GOLEM-CRYPTO-WEAK-DES", severity: "high", summary: "Triple DES cryptographic primitive detected.", recommendation: "Use AES-GCM or another modern authenticated encryption mode."},
	"golang.org/x/crypto/chacha20poly1305.New":          {assetType: "algorithm", name: "ChaCha20-Poly1305", primitive: "ae", strength: "strong", standard: "RFC 8439", oid: "1.2.840.113549.1.9.16.3.18", operationType: "encrypt/decrypt"},
	"golang.org/x/crypto/chacha20poly1305.NewX":         {assetType: "algorithm", name: "XChaCha20-Poly1305", primitive: "ae", strength: "strong", operationType: "encrypt/decrypt"},
	"crypto/rsa.SignPKCS1v15":                           {assetType: "algorithm", name: "rsa", primitive: "signature", strength: "acceptable", oid: "2.5.8.1.1", operationType: "sign", materialType: "private-key"},
	"crypto/rsa.SignPSS":                                {assetType: "algorithm", name: "rsa", primitive: "signature", strength: "acceptable", oid: "2.5.8.1.1", operationType: "sign", materialType: "private-key"},
	"crypto/rsa.Sign":                                   {assetType: "algorithm", name: "rsa", primitive: "signature", strength: "acceptable", oid: "2.5.8.1.1", operationType: "sign", materialType: "private-key"},
	"crypto/rsa.VerifyPKCS1v15":                         {assetType: "algorithm", name: "rsa", primitive: "signature", strength: "acceptable", oid: "2.5.8.1.1", operationType: "verify", materialType: "public-key"},
	"crypto/rsa.VerifyPSS":                              {assetType: "algorithm", name: "rsa", primitive: "signature", strength: "acceptable", oid: "2.5.8.1.1", operationType: "verify", materialType: "public-key"},
	"crypto/rsa.EncryptOAEP":                            {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "encrypt", materialType: "public-key"},
	"crypto/rsa.EncryptOAEPWithOptions":                 {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "encrypt", materialType: "public-key"},
	"crypto/rsa.EncryptPKCS1v15":                        {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "encrypt", materialType: "public-key"},
	"crypto/rsa.DecryptOAEP":                            {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "decrypt", materialType: "private-key"},
	"crypto/rsa.DecryptPKCS1v15":                        {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "decrypt", materialType: "private-key"},
	"crypto/rsa.DecryptPKCS1v15SessionKey":              {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "decrypt", materialType: "private-key"},
	"crypto/rsa.Decrypt":                                {assetType: "algorithm", name: "rsa", primitive: "pke", strength: "acceptable", oid: "2.5.8.1.1", operationType: "decrypt", materialType: "private-key"},
	"crypto/ecdsa.Sign":                                 {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "sign", materialType: "private-key"},
	"crypto/ecdsa.Verify":                               {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "verify", materialType: "public-key"},
	"crypto/ecdsa.VerifyASN1":                           {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "verify", materialType: "public-key"},
	"crypto/ecdsa.ParseRawPrivateKey":                   {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "parse", materialType: "private-key"},
	"crypto/ecdsa.ParseUncompressedPublicKey":           {assetType: "algorithm", name: "ecdsa", primitive: "signature", strength: "strong", oid: "1.2.840.10045.2.1", operationType: "parse", materialType: "public-key"},
	"crypto/ed25519.GenerateKey":                        {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "key-generation", materialType: "private-key"},
	"crypto/ed25519.NewKeyFromSeed":                     {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "parse", materialType: "private-key"},
	"crypto/ed25519.Verify":                             {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "verify", materialType: "public-key"},
	"crypto/ed25519.VerifyWithOptions":                  {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "verify", materialType: "public-key"},
	"golang.org/x/crypto/ed25519.GenerateKey":           {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "key-generation", materialType: "private-key"},
	"golang.org/x/crypto/ed25519.NewKeyFromSeed":        {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "parse", materialType: "private-key"},
	"golang.org/x/crypto/ed25519.Sign":                  {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "sign", materialType: "private-key"},
	"golang.org/x/crypto/ed25519.Verify":                {assetType: "algorithm", name: "Ed25519", primitive: "signature", strength: "strong", oid: "1.3.101.112", operationType: "verify", materialType: "public-key"},
	"crypto/dsa.GenerateKey":                            {assetType: "algorithm", name: "dsa", primitive: "signature", strength: "weak", oid: "1.2.840.10040.4.1", operationType: "key-generation", materialType: "private-key"},
	"crypto/dsa.Sign":                                   {assetType: "algorithm", name: "dsa", primitive: "signature", strength: "weak", oid: "1.2.840.10040.4.1", operationType: "sign", materialType: "private-key"},
	"crypto/dsa.Verify":                                 {assetType: "algorithm", name: "dsa", primitive: "signature", strength: "weak", oid: "1.2.840.10040.4.1", operationType: "verify", materialType: "public-key"},
	"crypto/mlkem.NewDecapsulationKey768":               {assetType: "algorithm", name: "ML-KEM-768", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.2", operationType: "parse", materialType: "private-key"},
	"crypto/mlkem.EncapsulationKey768.Encapsulate":      {assetType: "algorithm", name: "ML-KEM-768", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.2", operationType: "encapsulate", materialType: "shared-secret"},
	"crypto/mlkem.DecapsulationKey768.Decapsulate":      {assetType: "algorithm", name: "ML-KEM-768", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.2", operationType: "decapsulate", materialType: "shared-secret"},
	"crypto/mlkem.NewDecapsulationKey1024":              {assetType: "algorithm", name: "ML-KEM-1024", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.3", operationType: "parse", materialType: "private-key"},
	"crypto/mlkem.EncapsulationKey1024.Encapsulate":     {assetType: "algorithm", name: "ML-KEM-1024", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.3", operationType: "encapsulate", materialType: "shared-secret"},
	"crypto/mlkem.DecapsulationKey1024.Decapsulate":     {assetType: "algorithm", name: "ML-KEM-1024", primitive: "kem", strength: "strong", standard: "FIPS 203", oid: "2.16.840.1.101.3.4.4.3", operationType: "decapsulate", materialType: "shared-secret"},
	"crypto/hpke.GenerateKey":                           {assetType: "algorithm", name: "HPKE", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "key-generation", materialType: "private-key"},
	"crypto/hpke.DeriveKeyPair":                         {assetType: "algorithm", name: "HPKE", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "key-derivation", materialType: "private-key"},
	"crypto/hpke.NewPrivateKey":                         {assetType: "algorithm", name: "HPKE", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "parse", materialType: "private-key"},
	"crypto/hpke.NewPublicKey":                          {assetType: "algorithm", name: "HPKE", primitive: "kem", strength: "strong", standard: "RFC 9180", operationType: "parse", materialType: "public-key"},
	"crypto/rand.Int":                                   {assetType: "algorithm", name: "CSPRNG", primitive: "drbg", strength: "strong", operationType: "random"},
	"crypto/rand.Prime":                                 {assetType: "algorithm", name: "CSPRNG", primitive: "drbg", strength: "strong", operationType: "random"},
	"crypto/rand.Text":                                  {assetType: "algorithm", name: "CSPRNG", primitive: "drbg", strength: "strong", operationType: "random"},
	"golang.org/x/crypto/hkdf.New":                      {assetType: "algorithm", name: "HKDF", primitive: "kdf", strength: "strong", standard: "RFC 5869", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/hkdf.Extract":                  {assetType: "algorithm", name: "HKDF", primitive: "kdf", strength: "strong", standard: "RFC 5869", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/hkdf.Expand":                   {assetType: "algorithm", name: "HKDF", primitive: "kdf", strength: "strong", standard: "RFC 5869", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/scrypt.Key":                    {assetType: "algorithm", name: "scrypt", primitive: "kdf", strength: "strong", standard: "RFC 7914", oid: "1.3.6.1.4.1.11591.4.11", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/argon2.IDKey":                  {assetType: "algorithm", name: "Argon2id", primitive: "kdf", strength: "strong", standard: "RFC 9106", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/argon2.Key":                    {assetType: "algorithm", name: "Argon2i", primitive: "kdf", strength: "strong", standard: "RFC 9106", operationType: "key-derivation", materialType: "key"},
	"golang.org/x/crypto/bcrypt.GenerateFromPassword":   {assetType: "algorithm", name: "bcrypt", primitive: "kdf", strength: "acceptable", operationType: "hash", materialType: "password"},
	"golang.org/x/crypto/bcrypt.CompareHashAndPassword": {assetType: "algorithm", name: "bcrypt", primitive: "kdf", strength: "acceptable", operationType: "verify", materialType: "password"},
	"golang.org/x/crypto/curve25519.ScalarMult":         {assetType: "algorithm", name: "curveX25519", primitive: "key-agree", strength: "strong", oid: "1.3.101.110", operationType: "key-agreement", materialType: "shared-secret"},
	"golang.org/x/crypto/curve25519.ScalarBaseMult":     {assetType: "algorithm", name: "curveX25519", primitive: "key-agree", strength: "strong", oid: "1.3.101.110", operationType: "key-agreement", materialType: "public-key"},
	// crypto/tls: the functions and methods that make, accept or drive a
	// connection, load its key pair or change its configuration. A function
	// that names one side of the connection states it in role. The
	// configurations that are written as literals or field by field are read
	// in crypto_tls_use.go. The net/http rows serve TLS without a mention of
	// crypto/tls.
	"crypto/tls.Dial":                     {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "client"}},
	"crypto/tls.DialWithDialer":           {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "client"}},
	"crypto/tls.DialContext":              {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "client"}},
	"crypto/tls.Client":                   {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "client"}},
	"crypto/tls.QUICClient":               {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "client"}},
	"crypto/tls.Listen":                   {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "server"}},
	"crypto/tls.NewListener":              {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "server"}},
	"crypto/tls.Server":                   {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "server"}},
	"crypto/tls.QUICServer":               {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "server"}},
	"net/http.ListenAndServeTLS":          {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "server"}},
	"net/http.ServeTLS":                   {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use", properties: map[string]string{"role": "server"}},
	"crypto/tls.Handshake":                {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.HandshakeContext":         {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.Read":                     {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.Write":                    {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.Start":                    {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.HandleData":               {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.NextEvent":                {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.SetTransportParameters":   {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.SendSessionTicket":        {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.StoreSession":             {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.NewResumptionState":       {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.ResumptionState":          {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.Bytes":                    {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "use"},
	"crypto/tls.VerifyHostname":           {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "verify"},
	"crypto/tls.ParseSessionState":        {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "parse"},
	"crypto/tls.EncryptTicket":            {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "encrypt"},
	"crypto/tls.DecryptTicket":            {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "decrypt"},
	"crypto/tls.ExportKeyingMaterial":     {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "key-derivation", materialType: "key"},
	"crypto/tls.X509KeyPair":              {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "load-certificate-key-pair", materialType: "private-key"},
	"crypto/tls.Clone":                    {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "configure"},
	"crypto/tls.BuildNameToCertificate":   {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "configure"},
	"crypto/tls.NewLRUClientSessionCache": {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "configure"},
	"crypto/tls.SetSessionTicketKeys":     {assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "configure", materialType: "key"},
}

// hmacHashClasses names the HMAC each standard hash constructor builds, with
// the registered OID for that pairing (RFC 8018 appendix B.1 and RFC 4231
// section 3.1; HMAC-MD5 from the RSA Data Security digestAlgorithm arc).
// A hash outside the table (a SHA-3 hash, which crypto/sha3 does not offer
// as a func() hash.Hash, or a third-party constructor) leaves the asset a
// plain HMAC without an OID.
var hmacHashClasses = map[string]cryptoHashClass{
	"crypto/md5.New":           {name: "HMAC-MD5", oid: "1.2.840.113549.2.6"},
	"crypto/sha1.New":          {name: "HMAC-SHA-1", oid: "1.2.840.113549.2.7"},
	"crypto/sha256.New224":     {name: "HMAC-SHA-224", oid: "1.2.840.113549.2.8"},
	"crypto/sha256.New":        {name: "HMAC-SHA-256", oid: "1.2.840.113549.2.9"},
	"crypto/sha512.New384":     {name: "HMAC-SHA-384", oid: "1.2.840.113549.2.10"},
	"crypto/sha512.New":        {name: "HMAC-SHA-512", oid: "1.2.840.113549.2.11"},
	"crypto/sha512.New512_224": {name: "HMAC-SHA-512/224", oid: "1.2.840.113549.2.12"},
	"crypto/sha512.New512_256": {name: "HMAC-SHA-512/256", oid: "1.2.840.113549.2.13"},
}

type cryptoHashClass struct {
	name string
	oid  string
}

// mldsaParameterSets names the parameter set each crypto/mldsa constructor
// argument states, with the NIST CSOR OID for that set (FIPS 204).
var mldsaParameterSets = map[string]cryptoHashClass{
	"crypto/mldsa.MLDSA44": {name: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17"},
	"crypto/mldsa.MLDSA65": {name: "ML-DSA-65", oid: "2.16.840.1.101.3.4.3.18"},
	"crypto/mldsa.MLDSA87": {name: "ML-DSA-87", oid: "2.16.840.1.101.3.4.3.19"},
}

// cryptoArgumentSymbol names the object an argument refers to, through
// parentheses and a call: sha256.New names itself, mldsa.MLDSA44() names its
// callee. Anything else names nothing.
func cryptoArgumentSymbol(pkg *packages.Package, expr ast.Expr) string {
	if expr = ast.Unparen(expr); expr == nil {
		return ""
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		expr = ast.Unparen(call.Fun)
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if obj := pkg.TypesInfo.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil {
			return obj.Pkg().Path() + "." + obj.Name()
		}
	}
	return ""
}

// refineCryptoClassification fills in what a catalog row leaves to the call:
// the hash behind hmac.New and the parameter set of the crypto/mldsa
// constructors. A choice the code does not state stays unstated.
func refineCryptoClassification(pkg *packages.Package, symbol string, call *ast.CallExpr, class cryptoClassification) cryptoClassification {
	if call == nil || pkg.TypesInfo == nil || len(call.Args) == 0 {
		return class
	}
	switch symbol {
	case "crypto/hmac.New":
		if entry, ok := hmacHashClasses[cryptoArgumentSymbol(pkg, call.Args[0])]; ok {
			class.name, class.oid = entry.name, entry.oid
		}
	case "crypto/mldsa.GenerateKey":
		if entry, ok := mldsaParameterSets[cryptoArgumentSymbol(pkg, call.Args[0])]; ok {
			class.name, class.oid = entry.name, entry.oid
			class = class.with("parameterSet", entry.name)
		}
	case "crypto/mldsa.NewPrivateKey", "crypto/mldsa.NewPublicKey":
		if entry, ok := mldsaParameterSets[cryptoArgumentSymbol(pkg, call.Args[0])]; ok {
			class.oid = entry.oid
			class = class.with("parameterSet", entry.name)
		}
	}
	return class
}

func (a *Analyzer) cryptoEvidenceForFile(pkg *packages.Package, file *ast.File) *model.CryptoEvidence {
	crypto := &model.CryptoEvidence{}
	seenLibraries := map[string]bool{}
	seenAssets := map[string]bool{}
	seenOperations := map[string]bool{}
	seenMaterials := map[string]bool{}
	seenProtocols := map[string]bool{}
	seenFindings := map[string]bool{}
	for _, spec := range file.Imports {
		path := strings.Trim(spec.Path.Value, "\"")
		if family, ok := cryptoImportFamily(path); ok {
			r := a.nodeRange(spec)
			lib := model.CryptoLibrary{ID: stableID(pkg.ID, "crypto-library", path, r.Start.Filename, fmt.Sprint(r.Start.Line)), Path: path, Family: family, Standard: strings.HasPrefix(path, "crypto/"), UsageScope: fileRole(r.Start.Filename), PackagePath: pkg.PkgPath, Range: r}
			appendCryptoLibrary(crypto, seenLibraries, lib)
		}
	}
	calls := cryptoCallIdents(file)
	qualified := selectorIdents(file)
	initIndices := cryptoInitIndices(pkg)
	var functions []cryptoFunctionScope
	rangeBodies := map[*ast.BlockStmt]bool{}
	packageLiterals := cryptoPackageLiterals(pkg)
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return true
		}
		// Frames the walk has left: a node that starts at or after a
		// frame's end sits outside it, and the frames still open are the
		// ones it nests in.
		for len(functions) > 0 && functions[len(functions)-1].end <= n.Pos() {
			functions = functions[:len(functions)-1]
		}
		// Code outside every function runs in the package initializer, which
		// the call graph names pkg/path.init.
		function := pkg.PkgPath + ".init"
		if len(functions) > 0 {
			function = functions[len(functions)-1].symbol
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			functions = append(functions, cryptoAnonymousScope(pkg, functions, x, packageLiterals, x.End()))
			return true
		case *ast.RangeStmt:
			if rangeOverFunc(pkg, x.X) && x.Body != nil {
				rangeBodies[x.Body] = true
			}
		case *ast.BlockStmt:
			// The body of a range-over-func loop is compiled into its own
			// function, numbered like a literal at the point the loop starts.
			if rangeBodies[x] {
				functions = append(functions, cryptoAnonymousScope(pkg, functions, nil, packageLiterals, x.End()))
				return true
			}
		}
		record := func(node ast.Node, classes ...cryptoClassification) {
			for _, class := range classes {
				if class.name != "" {
					a.addCryptoClassification(crypto, pkg, node, class, function, seenAssets, seenOperations, seenMaterials, seenProtocols, seenFindings)
				}
			}
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if class, ok := a.cryptoClassificationForSelector(pkg, x, calls); ok {
				symbol := cryptoNodeSymbol(pkg, x)
				argument := a.algorithmArgument(pkg, symbol, x, calls[x.Sel])
				for _, variant := range a.cryptoVariants(pkg, symbol, calls[x.Sel], class) {
					variant.argument = argument
					a.addCryptoClassification(crypto, pkg, x, variant, function, seenAssets, seenOperations, seenMaterials, seenProtocols, seenFindings)
				}
			}
		case *ast.Ident:
			if symbol, ok := bareCryptoFunction(pkg, x); ok && !qualified[x] {
				class := refineCryptoClassification(pkg, symbol, calls[x], cryptoSymbolCatalog[symbol])
				argument := a.algorithmArgument(pkg, symbol, nil, calls[x])
				for _, variant := range a.cryptoVariants(pkg, symbol, calls[x], class) {
					variant.argument = argument
					a.addCryptoClassification(crypto, pkg, x, variant, function, seenAssets, seenOperations, seenMaterials, seenProtocols, seenFindings)
				}
			}
		case *ast.KeyValueExpr:
			record(x, a.tlsFieldUse(pkg, x))
			if ident, ok := x.Key.(*ast.Ident); ok && ident.Name == "InsecureSkipVerify" && insecureValue(pkg, x.Value) {
				a.addCryptoClassification(crypto, pkg, x, insecureSkipVerifyClass, function, seenAssets, seenOperations, seenMaterials, seenProtocols, seenFindings)
			}
		case *ast.CompositeLit:
			record(x, a.tlsLiteralUse(pkg, x))
			a.addTrustCustomisationFindings(crypto, pkg, x, seenFindings)
			a.addTLSConfigSiteEvidence(crypto, pkg, x, seenProtocols, seenFindings)
		case *ast.CallExpr:
			a.addEmbeddedPoolFinding(crypto, pkg, x, seenFindings)
			record(x, tlsNewUse(pkg, x), a.tlsArgumentUse(pkg, x))
			if source := randomReaderUse(pkg, x); source != nil {
				class := cryptoSymbolCatalog["crypto/rand.Read"]
				class.argument = model.AlgorithmArgument{AlgorithmArgumentKind: argLiteral}
				record(source, class)
			}
		case *ast.FuncDecl:
			functions = append(functions, cryptoFunctionScope{symbol: cryptoDeclSymbol(pkg, x, initIndices[x]), end: x.End()})
			if x.Body != nil {
				a.addTrustAssignmentFindings(crypto, pkg, x.Body, seenFindings)
			}
		case *ast.ValueSpec:
			record(x, tlsVariableUse(pkg, x))
			a.addLiteralCryptoMaterials(crypto, pkg, x.Names, x.Values, seenMaterials, seenFindings)
		case *ast.AssignStmt:
			record(x, a.tlsAssignmentUse(pkg, x))
			// cfg.InsecureSkipVerify = true, set after construction.
			if len(x.Lhs) == len(x.Rhs) {
				for i, lhs := range x.Lhs {
					if selector, ok := ast.Unparen(lhs).(*ast.SelectorExpr); ok && selector.Sel.Name == "InsecureSkipVerify" && insecureValue(pkg, x.Rhs[i]) {
						if typePath, ok := fieldOwnerTypePath(pkg, selector); ok && typePath == "crypto/tls.Config" {
							a.addCryptoClassification(crypto, pkg, x, insecureSkipVerifyClass, function, seenAssets, seenOperations, seenMaterials, seenProtocols, seenFindings)
						}
					}
				}
			}
			a.addTLSConfigAssignmentEvidence(crypto, pkg, x, seenProtocols, seenFindings)
			names := []*ast.Ident{}
			for _, lhs := range x.Lhs {
				if ident, ok := lhs.(*ast.Ident); ok {
					names = append(names, ident)
				}
			}
			a.addLiteralCryptoMaterials(crypto, pkg, names, x.Rhs, seenMaterials, seenFindings)
		}
		return true
	})
	if len(crypto.Libraries) == 0 && len(crypto.Assets) == 0 && len(crypto.Operations) == 0 && len(crypto.Materials) == 0 && len(crypto.Protocols) == 0 && len(crypto.Findings) == 0 {
		return nil
	}
	return crypto
}

var insecureSkipVerifyClass = cryptoClassification{assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "configure", ruleID: "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY", severity: "critical", summary: "TLS certificate verification is disabled.", recommendation: "Do not set InsecureSkipVerify except in tightly controlled test code."}

// insecureValue reports whether an InsecureSkipVerify value is true: by its
// constant value when the package type-checked (so a const, or (true),
// counts and a shadowed true does not), else by the literal true.
func insecureValue(pkg *packages.Package, expr ast.Expr) bool {
	if pkg.TypesInfo != nil {
		if _, ok := pkg.TypesInfo.Types[expr]; ok {
			return isConstantTrue(pkg, expr)
		}
	}
	ident, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && ident.Name == "true"
}

func cryptoImportFamily(path string) (string, bool) {
	if family, ok := cryptoImportFamilies[path]; ok {
		return family, true
	}
	if strings.HasPrefix(path, "golang.org/x/crypto/") {
		return "x-crypto", true
	}
	return "", false
}

// Trust-customisation findings (PLAN section 4.6): code that replaces Go's
// default trust decisions. Types are resolved through TypesInfo, never by
// name, so aliases match and other packages' structs with the same field
// names do not; field values are judged by their constant value or nil-ness,
// not their spelling.

// trustSettings is what one crypto/tls.Config or crypto/x509.VerifyOptions
// literal, or one field assignment, does to trust.
type trustSettings struct {
	typePath                                string
	rootField                               string
	customRoots, customVerify, skipVerifies bool
}

// trustFields returns the trust fields of a crypto/tls.Config or
// crypto/x509.VerifyOptions type.
func trustFields(typePath string) (rootField string, verifyFields map[string]bool, ok bool) {
	switch typePath {
	case "crypto/tls.Config":
		return "RootCAs", map[string]bool{"VerifyPeerCertificate": true, "VerifyConnection": true}, true
	case "crypto/x509.VerifyOptions":
		return "Roots", nil, true
	}
	return "", nil, false
}

// literalTrustSettings reads the trust fields set in a composite literal,
// including keys promoted from an embedded configuration.
func literalTrustSettings(pkg *packages.Package, lit *ast.CompositeLit) (trustSettings, bool) {
	litPath, named := compositeLiteralTypePath(pkg, lit)
	_, _, direct := trustFields(litPath)
	settings := trustSettings{}
	if named && direct {
		settings.typePath = litPath
		settings.rootField, _, _ = trustFields(litPath)
	}
	for _, elt := range lit.Elts {
		keyValue, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			// Unkeyed composite literals cannot be attributed to a field.
			return trustSettings{}, false
		}
		ident, ok := keyValue.Key.(*ast.Ident)
		if !ok {
			return trustSettings{}, false
		}
		owner, ok := literalKeyOwner(pkg, lit, ident)
		if !ok {
			continue
		}
		rootField, verifyFields, ok := trustFields(owner)
		if !ok || (settings.typePath != "" && settings.typePath != owner) {
			continue
		}
		settings.typePath, settings.rootField = owner, rootField
		settings.apply(pkg, ident.Name, keyValue.Value, verifyFields)
	}
	return settings, settings.typePath != ""
}

// literalKeyOwner returns the type that declares the field a literal key
// names: the literal's own type, or the embedded type the key is promoted
// from.
func literalKeyOwner(pkg *packages.Package, lit *ast.CompositeLit, key *ast.Ident) (string, bool) {
	if pkg.TypesInfo == nil {
		return "", false
	}
	typ := pkg.TypesInfo.TypeOf(lit)
	field, ok := pkg.TypesInfo.Uses[key].(*types.Var)
	if typ == nil || !ok || !field.IsField() {
		return compositeLiteralTypePath(pkg, lit)
	}
	_, index, _ := types.LookupFieldOrMethod(typ, true, field.Pkg(), field.Name())
	return declaringTypePath(typ, index)
}

// declaringTypePath follows a field's embedding path from typ and returns the
// named type that declares the field at its end.
func declaringTypePath(typ types.Type, index []int) (string, bool) {
	for i := 0; i+1 < len(index); i++ {
		if pointer, ok := typ.Underlying().(*types.Pointer); ok {
			typ = pointer.Elem()
		}
		strct, ok := typ.Underlying().(*types.Struct)
		if !ok || index[i] >= strct.NumFields() {
			return "", false
		}
		typ = strct.Field(index[i]).Type()
	}
	return namedTypePath(typ)
}

// apply records the effect of setting field to value.
func (s *trustSettings) apply(pkg *packages.Package, field string, value ast.Expr, verifyFields map[string]bool) {
	switch {
	case field == s.rootField:
		s.customRoots = s.customRoots || !isTrustNeutral(pkg, value, field)
	case verifyFields[field]:
		s.customVerify = s.customVerify || !isTrustNeutral(pkg, value, field)
	case field == "InsecureSkipVerify":
		s.skipVerifies = s.skipVerifies || isConstantTrue(pkg, value)
	}
}

func (a *Analyzer) addTrustCustomisationFindings(crypto *model.CryptoEvidence, pkg *packages.Package, lit *ast.CompositeLit, seenFindings map[string]bool) {
	if settings, ok := literalTrustSettings(pkg, lit); ok {
		a.addTrustFindings(crypto, pkg, lit, settings, seenFindings)
		if settings.customVerify && settings.skipVerifies {
			a.addVerifyReplacedFinding(crypto, pkg, lit, settings.typePath, seenFindings)
		}
	}
}

func (a *Analyzer) addTrustFindings(crypto *model.CryptoEvidence, pkg *packages.Package, node ast.Node, settings trustSettings, seenFindings map[string]bool) {
	if settings.customRoots {
		a.addCryptoFinding(crypto, pkg, node, seenFindings, model.CryptoFinding{
			RuleID:         "GOLEM-CRYPTO-TLS-CUSTOM-ROOTS",
			Severity:       "low",
			Confidence:     "type-resolved",
			Summary:        "TLS verification uses a custom trust root pool instead of the system roots.",
			Recommendation: "Review the custom root set: certificates distrusted by the platform or the Go toolchain can still be trusted here, and platform updates no longer apply.",
			Properties:     map[string]string{"field": settings.rootField, "type": settings.typePath},
		})
	}
	if settings.customVerify {
		a.addCryptoFinding(crypto, pkg, node, seenFindings, model.CryptoFinding{
			RuleID:         "GOLEM-CRYPTO-TLS-CUSTOM-VERIFY",
			Severity:       "medium",
			Confidence:     "type-resolved",
			Summary:        "TLS verification runs a custom callback.",
			Recommendation: "Review the callback: it runs after Go's standard verification, unless InsecureSkipVerify is also set, in which case it is the only verification left.",
			Properties:     map[string]string{"type": settings.typePath},
		})
	}
}

func (a *Analyzer) addVerifyReplacedFinding(crypto *model.CryptoEvidence, pkg *packages.Package, node ast.Node, typePath string, seenFindings map[string]bool) {
	a.addCryptoFinding(crypto, pkg, node, seenFindings, model.CryptoFinding{
		RuleID:         "GOLEM-CRYPTO-TLS-VERIFY-REPLACED",
		Severity:       "high",
		Confidence:     "type-resolved",
		Summary:        "InsecureSkipVerify is combined with a custom verify callback, fully replacing Go's certificate verification.",
		Recommendation: "The custom callback is the only verification left, and Go's distrust decisions no longer apply; make sure it validates chains itself, including any intermediates the server presents.",
		Properties:     map[string]string{"type": typePath},
	})
}

// trustTarget identifies the configuration a statement changes: the
// variable it is held in, or the expression for anything else (s.cfg).
type trustTarget struct {
	object types.Object
	expr   string
}

// trustState tracks one configuration through a function body: where it was
// made to skip verification and where it got a custom callback, and whether
// both came from a single literal (already reported).
type trustState struct {
	skipNode, verifyNode ast.Node
	sameLiteral          bool
}

// addTrustAssignmentFindings covers configurations changed after
// construction: cfg.RootCAs = pool, cfg.VerifyPeerCertificate = f,
// cfg.InsecureSkipVerify = true. Each such assignment is reported like the
// literal field it sets, and a configuration that, within one function body,
// both skips verification and gets a callback (in any mix of literals and
// assignments) is reported as GOLEM-CRYPTO-TLS-VERIFY-REPLACED.
func (a *Analyzer) addTrustAssignmentFindings(crypto *model.CryptoEvidence, pkg *packages.Package, body *ast.BlockStmt, seenFindings map[string]bool) {
	if pkg.TypesInfo == nil {
		return
	}
	states := map[trustTarget]*trustState{}
	var order []trustTarget
	state := func(target trustTarget) *trustState {
		if states[target] == nil {
			states[target] = &trustState{}
			order = append(order, target)
		}
		return states[target]
	}
	record := func(lhs, rhs ast.Expr, stmt ast.Node) {
		if lit := compositeLiteralOf(rhs); lit != nil {
			if settings, ok := literalTrustSettings(pkg, lit); ok && (settings.skipVerifies || settings.customVerify) {
				st := state(trustTargetOf(pkg, lhs))
				st.sameLiteral = settings.skipVerifies && settings.customVerify
				if settings.skipVerifies {
					st.skipNode = lit
				}
				if settings.customVerify {
					st.verifyNode = lit
				}
			}
			return
		}
		selector, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
		if !ok {
			return
		}
		typePath, ok := fieldOwnerTypePath(pkg, selector)
		if !ok {
			return
		}
		rootField, verifyFields, ok := trustFields(typePath)
		if !ok {
			return
		}
		settings := trustSettings{typePath: typePath, rootField: rootField}
		settings.apply(pkg, selector.Sel.Name, rhs, verifyFields)
		a.addTrustFindings(crypto, pkg, stmt, settings, seenFindings)
		if settings.skipVerifies || settings.customVerify {
			st := state(trustTargetOf(pkg, selector.X))
			st.sameLiteral = false
			if settings.skipVerifies {
				st.skipNode = stmt
			}
			if settings.customVerify {
				st.verifyNode = stmt
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) == len(x.Rhs) {
				for i := range x.Lhs {
					record(x.Lhs[i], x.Rhs[i], x)
				}
			}
		case *ast.ValueSpec:
			if len(x.Names) == len(x.Values) {
				for i := range x.Names {
					record(x.Names[i], x.Values[i], x)
				}
			}
		}
		return true
	})
	for _, target := range order {
		st := states[target]
		if st.skipNode == nil || st.verifyNode == nil || st.sameLiteral {
			continue
		}
		node := st.verifyNode
		if st.skipNode.Pos() > node.Pos() {
			node = st.skipNode
		}
		a.addVerifyReplacedFinding(crypto, pkg, node, "crypto/tls.Config", seenFindings)
	}
}

// compositeLiteralOf returns the literal of T{...} or &T{...}.
func compositeLiteralOf(expr ast.Expr) *ast.CompositeLit {
	expr = ast.Unparen(expr)
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = ast.Unparen(unary.X)
	}
	lit, _ := expr.(*ast.CompositeLit)
	return lit
}

func trustTargetOf(pkg *packages.Package, expr ast.Expr) trustTarget {
	expr = ast.Unparen(expr)
	if ident, ok := expr.(*ast.Ident); ok {
		if object := pkg.TypesInfo.ObjectOf(ident); object != nil {
			return trustTarget{object: object}
		}
	}
	return trustTarget{expr: types.ExprString(expr)}
}

// fieldOwnerTypePath returns the "package/path.TypeName" of the struct a
// field selector reads (through pointers and aliases).
func fieldOwnerTypePath(pkg *packages.Package, selector *ast.SelectorExpr) (string, bool) {
	selection, ok := pkg.TypesInfo.Selections[selector]
	if !ok || selection.Kind() != types.FieldVal {
		return "", false
	}
	return declaringTypePath(selection.Recv(), selection.Index())
}

// isConstantTrue reports whether expr is a boolean constant equal to true
// (true, (true), a true-valued const); a shadowed identifier named true is
// not.
func isConstantTrue(pkg *packages.Package, expr ast.Expr) bool {
	tv, ok := pkg.TypesInfo.Types[expr]
	return ok && tv.Value != nil && tv.Value.Kind() == constant.Bool && constant.BoolVal(tv.Value)
}

// isTrustNeutral reports whether setting field to expr leaves trust as it
// was: nil, or the same field copied from another configuration, which is
// reported where that one was customised.
func isTrustNeutral(pkg *packages.Package, expr ast.Expr, field string) bool {
	expr = ast.Unparen(expr)
	if tv, ok := pkg.TypesInfo.Types[expr]; ok && tv.IsNil() {
		return true
	}
	if selector, ok := expr.(*ast.SelectorExpr); ok && selector.Sel.Name == field {
		if typePath, ok := fieldOwnerTypePath(pkg, selector); ok {
			_, _, isTrustType := trustFields(typePath)
			return isTrustType
		}
	}
	return false
}

// TLS configuration sites: what one crypto/tls.Config literal or one field
// assignment sets for protocol versions, key-exchange groups and cipher
// suites. Since Go 1.24 the default groups start with the hybrid
// X25519MLKEM768, so an explicit CurvePreferences list is the fact a
// post-quantum review turns on: a program that turns the hybrid group off
// must say so in its report, not look post-quantum by default. Values are
// read by their constant value when the type checker folded them; anything
// else is reported as unknown, never guessed from a name.

// tlsSetting is one resolved field value: the name (a version, a group, a
// cipher suite, or the decimal value when the registries name none), where
// it came from (constant, literal, mixed, unknown), and the numeric value
// the constant folding produced for the comparisons the finding needs.
type tlsSetting struct {
	value   string
	source  string
	numeric uint64
}

// tlsConfigSettings is what one configuration site sets. A field the site
// does not mention stays unset and produces no property.
type tlsConfigSettings struct {
	minVersion, maxVersion                tlsSetting
	curves, ciphers                       []tlsSetting
	hasMin, hasMax, hasCurves, hasCiphers bool
	// curveKind and cipherKind state how each list was chosen.
	curveKind, cipherKind string
}

// tlsVersionNames resolves the crypto/tls version constants, including the
// deprecated VersionSSL30. 0 is the package default and counts as unset,
// not as a version.
var tlsVersionNames = map[uint64]string{
	0x0300: "ssl3.0",
	0x0301: "1.0",
	0x0302: "1.1",
	0x0303: "1.2",
	0x0304: "1.3",
}

// tlsCurveNames resolves crypto/tls.CurveID values to the group names
// cdxgen's own default-groups property spells (secp256r1, x25519,
// X25519MLKEM768), so a configured list and the library default join by
// name. A value outside the table is reported as its decimal value.
var tlsCurveNames = map[uint64]string{
	23:   "secp256r1",
	24:   "secp384r1",
	25:   "secp521r1",
	29:   "x25519",
	512:  "MLKEM512",
	513:  "MLKEM768",
	514:  "MLKEM1024",
	4587: "SecP256r1MLKEM768",
	4588: "X25519MLKEM768",
	4589: "SecP384r1MLKEM1024",
}

// tlsConfigFields are the crypto/tls.Config fields a site reports.
var tlsConfigFields = map[string]bool{"MinVersion": true, "MaxVersion": true, "CurvePreferences": true, "CipherSuites": true}

// resolveTLSValue folds expr to its constant value and names it. source is
// constant when a named constant resolved, literal when a plain numeric
// literal was given, and unknown with value "unknown" when nothing folded.
func resolveTLSValue(pkg *packages.Package, expr ast.Expr, names map[uint64]string) tlsSetting {
	setting := tlsSetting{value: "unknown", source: "unknown"}
	if pkg.TypesInfo == nil {
		return setting
	}
	tv, ok := pkg.TypesInfo.Types[expr]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.Int {
		return setting
	}
	setting.numeric, _ = constant.Uint64Val(tv.Value)
	if name, ok := names[setting.numeric]; ok {
		setting.value = name
	} else {
		setting.value = tv.Value.String()
	}
	setting.source = "literal"
	if _, ok := ast.Unparen(expr).(*ast.BasicLit); !ok {
		setting.source = "constant"
	}
	return setting
}

// resolveTLSList resolves a field whose value is a list of crypto/tls
// constants: a composite literal resolves element by element, an unknown
// expression resolves as one unknown. name resolves the numeric values
// (nil names a value by the constant object's own name, which is how the
// cipher suites read).
func resolveTLSList(pkg *packages.Package, expr ast.Expr, names map[uint64]string) []tlsSetting {
	lit, ok := ast.Unparen(expr).(*ast.CompositeLit)
	if !ok || pkg.TypesInfo == nil {
		return []tlsSetting{{value: "unknown", source: "unknown"}}
	}
	settings := make([]tlsSetting, 0, len(lit.Elts))
	for _, elt := range lit.Elts {
		if names == nil {
			if symbol := tlsConstantName(pkg, elt); symbol != "" {
				settings = append(settings, tlsSetting{value: symbol, source: "constant"})
				continue
			}
			settings = append(settings, resolveTLSValue(pkg, elt, nil))
			continue
		}
		settings = append(settings, resolveTLSValue(pkg, elt, names))
	}
	return settings
}

// tlsConstantName names a constant the type checker folded, by the object
// it came from: the cipher suites are named by their Go constants, which
// carry the IANA names.
func tlsConstantName(pkg *packages.Package, expr ast.Expr) string {
	switch named := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if _, ok := pkg.TypesInfo.Uses[named].(*types.Const); ok {
			return named.Name
		}
	case *ast.SelectorExpr:
		if object, ok := pkg.TypesInfo.Uses[named.Sel].(*types.Const); ok {
			return object.Name()
		}
	}
	return ""
}

// listSource names where a resolved list came from.
func listSource(settings []tlsSetting) string {
	constant, literal := 0, 0
	for _, setting := range settings {
		switch setting.source {
		case "constant":
			constant++
		case "literal":
			literal++
		default:
			return "unknown"
		}
	}
	switch {
	case constant != 0 && literal != 0:
		return "mixed"
	case literal != 0:
		return "literal"
	default:
		return "constant"
	}
}

func (s *tlsConfigSettings) apply(pkg *packages.Package, field string, value ast.Expr) {
	switch field {
	case "MinVersion":
		setting := resolveTLSValue(pkg, value, tlsVersionNames)
		// 0 is the package default and counts as unset; an expression the
		// checker could not fold is reported as unknown.
		if setting.source == "unknown" || setting.numeric != 0 {
			s.minVersion, s.hasMin = setting, true
		}
	case "MaxVersion":
		setting := resolveTLSValue(pkg, value, tlsVersionNames)
		if setting.source == "unknown" || setting.numeric != 0 {
			s.maxVersion, s.hasMax = setting, true
		}
	case "CurvePreferences":
		if curves := resolveTLSList(pkg, value, tlsCurveNames); len(curves) > 0 {
			s.curves, s.hasCurves = curves, true
			s.curveKind = writtenList(pkg, value)
		}
	case "CipherSuites":
		if ciphers := resolveTLSList(pkg, value, nil); len(ciphers) > 0 {
			s.ciphers, s.hasCiphers = ciphers, true
			s.cipherKind = writtenList(pkg, value)
		}
	}
}

// properties lays the site out for the report. A field the site does not
// mention has no key; an unknown expression is the value "unknown" with a
// source of "unknown".
func (s *tlsConfigSettings) properties() map[string]string {
	properties := map[string]string{}
	if s.hasMin {
		properties["minVersion"], properties["minVersionSource"] = s.minVersion.value, s.minVersion.source
	}
	if s.hasMax {
		properties["maxVersion"], properties["maxVersionSource"] = s.maxVersion.value, s.maxVersion.source
	}
	if s.hasCurves {
		properties["curvePreferences"] = tlsSettingValues(s.curves)
		properties["curvePreferencesSource"] = listSource(s.curves)
	}
	if s.hasCiphers {
		properties["cipherSuites"] = tlsSettingValues(s.ciphers)
		properties["cipherSuitesSource"] = listSource(s.ciphers)
	}
	return properties
}

func tlsSettingValues(settings []tlsSetting) string {
	values := make([]string, len(settings))
	for i, setting := range settings {
		values[i] = setting.value
	}
	return strings.Join(values, ",")
}

// writtenList is "literal" or "constant" when every element of a composite
// list states its value the same way, and "" otherwise.
func writtenList(pkg *packages.Package, expr ast.Expr) string {
	lit, ok := ast.Unparen(expr).(*ast.CompositeLit)
	if !ok || pkg.TypesInfo == nil {
		return ""
	}
	kind := ""
	for _, element := range lit.Elts {
		tv, ok := pkg.TypesInfo.Types[element]
		if !ok || tv.Value == nil {
			return ""
		}
		each := constantKind(pkg, element)
		if kind != "" && kind != each {
			return ""
		}
		kind = each
	}
	return kind
}

// argument is how the algorithms the site names were chosen. A site that
// names only versions, or whose two lists differ, states nothing.
func (s *tlsConfigSettings) argument() model.AlgorithmArgument {
	var kind string
	switch {
	case s.hasCurves && s.hasCiphers:
		if s.curveKind == s.cipherKind {
			kind = s.curveKind
		}
	case s.hasCurves:
		kind = s.curveKind
	case s.hasCiphers:
		kind = s.cipherKind
	}
	return model.AlgorithmArgument{AlgorithmArgumentKind: kind}
}

func (s *tlsConfigSettings) empty() bool {
	return !s.hasMin && !s.hasMax && !s.hasCurves && !s.hasCiphers
}

// addTLSConfigSiteEvidence reports the crypto/tls.Config fields one literal
// sets, at the literal's position.
func (a *Analyzer) addTLSConfigSiteEvidence(crypto *model.CryptoEvidence, pkg *packages.Package, lit *ast.CompositeLit, seenProtocols map[string]bool, seenFindings map[string]bool) {
	settings := &tlsConfigSettings{}
	for _, elt := range lit.Elts {
		keyValue, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			// Unkeyed composite literals cannot be attributed to a field.
			return
		}
		ident, ok := keyValue.Key.(*ast.Ident)
		if !ok {
			return
		}
		if !tlsConfigFields[ident.Name] || a.deadTLSWrites[keyValue.Colon] {
			continue
		}
		if owner, ok := literalKeyOwner(pkg, lit, ident); ok && owner == "crypto/tls.Config" {
			settings.apply(pkg, ident.Name, keyValue.Value)
		}
	}
	a.addTLSConfigRecord(crypto, pkg, lit, settings, seenProtocols, seenFindings)
}

// addTLSConfigAssignmentEvidence reports a field set after construction:
// cfg.MinVersion = tls.VersionTLS10 and friends.
func (a *Analyzer) addTLSConfigAssignmentEvidence(crypto *model.CryptoEvidence, pkg *packages.Package, stmt *ast.AssignStmt, seenProtocols map[string]bool, seenFindings map[string]bool) {
	if pkg.TypesInfo == nil || len(stmt.Lhs) != len(stmt.Rhs) {
		return
	}
	for i, lhs := range stmt.Lhs {
		selector, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
		if !ok || !tlsConfigFields[selector.Sel.Name] || a.deadTLSWrites[selector.Sel.Pos()] {
			continue
		}
		typePath, ok := fieldOwnerTypePath(pkg, selector)
		if !ok || typePath != "crypto/tls.Config" {
			continue
		}
		settings := &tlsConfigSettings{}
		settings.apply(pkg, selector.Sel.Name, stmt.Rhs[i])
		a.addTLSConfigRecord(crypto, pkg, stmt, settings, seenProtocols, seenFindings)
	}
}

// addTLSConfigRecord emits one protocol record per configuration site and
// the legacy-version finding when the site lets TLS below 1.2 through.
func (a *Analyzer) addTLSConfigRecord(crypto *model.CryptoEvidence, pkg *packages.Package, node ast.Node, settings *tlsConfigSettings, seenProtocols map[string]bool, seenFindings map[string]bool) {
	if settings.empty() {
		return
	}
	r := a.nodeRange(node)
	usageScope := fileRole(r.Start.Filename)
	protocol := model.CryptoProtocol{ID: stableID("crypto-protocol", "tls", "config", r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), Name: "TLS", Type: "tls", PackagePath: pkg.PkgPath, Symbol: "crypto/tls.Config", UsageScope: usageScope, Range: r, Properties: settings.properties(), AlgorithmArgument: settings.argument()}
	appendCryptoProtocol(crypto, seenProtocols, protocol)
	// RFC 8996 deprecates everything below TLS 1.2: a minimum below it lets
	// a legacy version through, and a maximum below it allows nothing else.
	if settings.hasMin && legacyTLSVersion(settings.minVersion) {
		a.addLegacyTLSVersionFinding(crypto, pkg, r, usageScope, "MinVersion", settings.minVersion.value, seenFindings)
	}
	if settings.hasMax && legacyTLSVersion(settings.maxVersion) {
		a.addLegacyTLSVersionFinding(crypto, pkg, r, usageScope, "MaxVersion", settings.maxVersion.value, seenFindings)
	}
}

// legacyTLSVersion reports whether a resolved version is below TLS 1.2. An
// unknown value is not a version and raises nothing.
func legacyTLSVersion(setting tlsSetting) bool {
	return setting.source != "unknown" && setting.numeric != 0 && setting.numeric < 0x0303
}

func (a *Analyzer) addLegacyTLSVersionFinding(crypto *model.CryptoEvidence, pkg *packages.Package, r model.Range, usageScope, field, version string, seenFindings map[string]bool) {
	finding := model.CryptoFinding{ID: stableID(pkg.ID, "GOLEM-CRYPTO-TLS-LEGACY-VERSION", field, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), RuleID: "GOLEM-CRYPTO-TLS-LEGACY-VERSION", Severity: "high", Confidence: "type-resolved", Summary: "TLS is configured to accept a deprecated protocol version (" + version + ").", Recommendation: "Set MinVersion to tls.VersionTLS12 or higher and leave MaxVersion unset or at TLS 1.2 or higher; RFC 8996 deprecates TLS 1.0 and 1.1.", PackagePath: pkg.PkgPath, UsageScope: usageScope, Range: r, Properties: map[string]string{"field": field, "type": "crypto/tls.Config", "version": version}}
	appendCryptoFinding(crypto, seenFindings, finding)
}

// The post-quantum TLS GODEBUG settings: Go 1.24 turns the hybrid
// X25519MLKEM768 key exchange on by default and tlsmlkem=0 turns it off;
// Go 1.26 adds SecP256r1MLKEM768 and SecP384r1MLKEM1024 to the defaults and
// tlssecpmlkem=0 turns those off. Either applies to the whole process,
// whatever the code configures. Go reads them from the main module's go.mod
// godebug lines and from //go:debug directives in the main package; the
// godebug lines of a dependency's go.mod have no effect and are not read.
// Each setting is reported with the file and line that states it, on the
// crypto evidence's properties, because no configuration site owns it.
var cryptoGodebugSettings = map[string]bool{"tlsmlkem": true, "tlssecpmlkem": true}

type godebugEntry struct {
	name, value string
	line        int
}

// goModGodebugEntries reads the name=value settings of a go.mod's godebug
// lines, in the single-line and the block form. A file that cannot be read
// yields nothing: the setting is reported only where it can be read.
func goModGodebugEntries(path string, files *overlay.Files) []godebugEntry {
	data, err := files.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []godebugEntry
	inBlock := false
	for i, line := range strings.Split(string(data), "\n") {
		if comment := strings.Index(line, "//"); comment >= 0 {
			line = line[:comment]
		}
		line = strings.TrimSpace(line)
		switch {
		case !inBlock && strings.HasPrefix(line, "godebug") && strings.TrimSpace(strings.TrimPrefix(line, "godebug")) == "(":
			inBlock = true
		case inBlock && line == ")":
			inBlock = false
		case inBlock:
			if name, value, ok := godebugPair(line); ok {
				entries = append(entries, godebugEntry{name, value, i + 1})
			}
		case strings.HasPrefix(line, "godebug ") || strings.HasPrefix(line, "godebug\t"):
			if name, value, ok := godebugPair(strings.TrimSpace(strings.TrimPrefix(line, "godebug"))); ok {
				entries = append(entries, godebugEntry{name, value, i + 1})
			}
		}
	}
	return entries
}

func godebugPair(text string) (string, string, bool) {
	name, value, found := strings.Cut(text, "=")
	if !found {
		return "", "", false
	}
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if name == "" || value == "" || strings.ContainsAny(value, " \t") {
		return "", "", false
	}
	return name, value, true
}

// goDebugDirectiveEntries reads a //go:debug directive comment, which may
// carry several comma-separated name=value settings.
func goDebugDirectiveEntries(text string) [][2]string {
	if !strings.HasPrefix(text, "//go:debug ") && !strings.HasPrefix(text, "//go:debug\t") {
		return nil
	}
	var pairs [][2]string
	for _, part := range strings.Split(strings.TrimSpace(strings.TrimPrefix(text, "//go:debug")), ",") {
		if name, value, ok := godebugPair(part); ok {
			pairs = append(pairs, [2]string{name, value})
		}
	}
	return pairs
}

// applyCryptoGodebugSettings records the post-quantum TLS GODEBUG settings
// the main modules set, in their go.mod godebug lines and in the //go:debug
// directives of their main packages. A module that sets none adds nothing.
func (a *Analyzer) applyCryptoGodebugSettings(report *model.Report) {
	if report.Crypto == nil {
		return
	}
	values := map[string]map[string]bool{}
	sources := map[string]map[string]bool{}
	record := func(name, value, source string) {
		if !cryptoGodebugSettings[name] {
			return
		}
		if values[name] == nil {
			values[name], sources[name] = map[string]bool{}, map[string]bool{}
		}
		values[name][value] = true
		sources[name][source] = true
	}
	mainGoMods := map[string]bool{}
	for _, module := range report.Modules {
		if !module.Main || module.GoMod == "" {
			continue
		}
		mainGoMods[module.GoMod] = true
		for _, entry := range goModGodebugEntries(module.GoMod, a.options.overlay) {
			record(entry.name, entry.value, fmt.Sprintf("%s:%d", module.GoMod, entry.line))
		}
	}
	for _, pkg := range a.packageByPath {
		if pkg.Module == nil || !mainGoMods[pkg.Module.GoMod] || pkg.Name != "main" {
			continue
		}
		for _, file := range pkg.Syntax {
			if file == nil {
				continue
			}
			for _, group := range file.Comments {
				// Go reads //go:debug directives only before the package
				// clause.
				if group.Pos() >= file.Package {
					continue
				}
				for _, comment := range group.List {
					for _, pair := range goDebugDirectiveEntries(comment.Text) {
						p := a.fset.Position(comment.Pos())
						record(pair[0], pair[1], fmt.Sprintf("%s:%d", p.Filename, p.Line))
					}
				}
			}
		}
	}
	if len(values) == 0 {
		return
	}
	if report.Crypto.Properties == nil {
		report.Crypto.Properties = map[string]string{}
	}
	for name := range values {
		report.Crypto.Properties["godebug:"+name] = strings.Join(sortedStrings(keysOf(values[name])), ",")
		report.Crypto.Properties["godebug:"+name+":sources"] = strings.Join(sortedStrings(keysOf(sources[name])), ";")
	}
}

func keysOf[V any](set map[string]V) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	return keys
}

// addEmbeddedPoolFinding flags (*crypto/x509.CertPool).AppendCertsFromPEM
// calls whose argument is a package-level variable carrying a //go:embed
// directive (a []byte, or a string converted with []byte(...)), in this
// package or another one: a certificate pool compiled into the binary, which
// no store update can revoke.
func (a *Analyzer) addEmbeddedPoolFinding(crypto *model.CryptoEvidence, pkg *packages.Package, call *ast.CallExpr, seenFindings map[string]bool) {
	if pkg.TypesInfo == nil || len(call.Args) != 1 {
		return
	}
	var method *types.Func
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		method, _ = pkg.TypesInfo.Uses[fun.Sel].(*types.Func)
	case *ast.Ident:
		method, _ = pkg.TypesInfo.Uses[fun].(*types.Func)
	}
	if method == nil || method.Name() != "AppendCertsFromPEM" {
		return
	}
	signature, ok := method.Type().(*types.Signature)
	if !ok || signature.Recv() == nil || !isCertPoolType(signature.Recv().Type()) {
		return
	}
	variable := embeddedArgumentVariable(pkg, call.Args[0])
	if variable == nil || !a.varDeclHasGoEmbed(pkg, variable) {
		return
	}
	properties := map[string]string{"variable": variable.Name()}
	if variable.Pkg() != pkg.Types {
		properties["package"] = variable.Pkg().Path()
	}
	a.addCryptoFinding(crypto, pkg, call, seenFindings, model.CryptoFinding{
		RuleID:         "GOLEM-CRYPTO-X509-EMBEDDED-POOL",
		Severity:       "low",
		Confidence:     "type-resolved",
		Summary:        "A certificate pool is built from a //go:embed package variable compiled into the binary.",
		Recommendation: "Embedded trust pools ignore later CA updates and distrust decisions; load roots from the system store or a refreshable source instead.",
		Properties:     properties,
	})
}

// embeddedArgumentVariable unwraps parentheses, []byte(...) conversions and
// x[:] slices down to a package-level variable, or returns nil.
func embeddedArgumentVariable(pkg *packages.Package, expr ast.Expr) *types.Var {
	for {
		switch x := ast.Unparen(expr).(type) {
		case *ast.CallExpr:
			if tv, ok := pkg.TypesInfo.Types[x.Fun]; !ok || !tv.IsType() || len(x.Args) != 1 {
				return nil
			}
			expr = x.Args[0]
		case *ast.SliceExpr:
			expr = x.X
		case *ast.Ident:
			return packageLevelVar(pkg.TypesInfo.Uses[x])
		case *ast.SelectorExpr:
			return packageLevelVar(pkg.TypesInfo.Uses[x.Sel])
		default:
			return nil
		}
	}
}

func packageLevelVar(object types.Object) *types.Var {
	variable, ok := object.(*types.Var)
	if !ok || variable.Pkg() == nil || variable.Parent() != variable.Pkg().Scope() {
		return nil
	}
	return variable
}

func (a *Analyzer) addCryptoFinding(crypto *model.CryptoEvidence, pkg *packages.Package, node ast.Node, seenFindings map[string]bool, finding model.CryptoFinding) {
	r := a.nodeRange(node)
	finding.ID = stableID(pkg.ID, finding.RuleID, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column))
	finding.PackagePath = pkg.PkgPath
	finding.UsageScope = fileRole(r.Start.Filename)
	finding.Range = r
	appendCryptoFinding(crypto, seenFindings, finding)
}

// compositeLiteralTypePath resolves the named type of a composite literal and
// returns "package/path.TypeName".
func compositeLiteralTypePath(pkg *packages.Package, lit *ast.CompositeLit) (string, bool) {
	if pkg.TypesInfo == nil {
		return "", false
	}
	typeValue := pkg.TypesInfo.TypeOf(lit)
	if typeValue == nil {
		return "", false
	}
	return namedTypePath(typeValue)
}

// namedTypePath returns "package/path.TypeName" for a named type, a pointer
// to one, or an alias of either.
func namedTypePath(typeValue types.Type) (string, bool) {
	typeValue = types.Unalias(typeValue)
	if pointer, ok := typeValue.(*types.Pointer); ok {
		typeValue = types.Unalias(pointer.Elem())
	}
	named, ok := typeValue.(*types.Named)
	if !ok {
		return "", false
	}
	obj := named.Obj()
	if obj == nil || obj.Pkg() == nil {
		return "", false
	}
	return obj.Pkg().Path() + "." + obj.Name(), true
}

// isCertPoolType reports whether the type is *crypto/x509.CertPool.
func isCertPoolType(typeValue types.Type) bool {
	if _, ok := types.Unalias(typeValue).(*types.Pointer); !ok {
		return false
	}
	path, ok := namedTypePath(typeValue)
	return ok && path == "crypto/x509.CertPool"
}

// varDeclHasGoEmbed reports whether the variable is declared with a
// //go:embed directive. The directive belongs to the variable's own spec:
// in a grouped var ( ... ) block it sits above that spec, and blank lines
// between it and the declaration are allowed, as cmd/go allows them. The
// declaration is looked up in the variable's package, which may be an import
// of pkg.
func (a *Analyzer) varDeclHasGoEmbed(pkg *packages.Package, variable *types.Var) bool {
	declPkg := pkg
	if variable.Pkg() != pkg.Types {
		declPkg = pkg.Imports[variable.Pkg().Path()]
		if declPkg == nil {
			return false
		}
	}
	for _, file := range declPkg.Syntax {
		if file.Pos() > variable.Pos() || variable.Pos() > file.End() {
			continue
		}
		previousEnd := file.Name.End()
		for _, decl := range file.Decls {
			genDecl, ok := decl.(*ast.GenDecl)
			if !ok || genDecl.Tok != token.VAR || genDecl.End() < variable.Pos() {
				previousEnd = decl.End()
				continue
			}
			if genDecl.Pos() > variable.Pos() {
				return false
			}
			specStart := token.Pos(0)
			if genDecl.Lparen.IsValid() {
				previousEnd = genDecl.Lparen
			}
			for _, spec := range genDecl.Specs {
				valueSpec := spec.(*ast.ValueSpec)
				specStart = valueSpec.Pos()
				if !genDecl.Lparen.IsValid() {
					specStart = genDecl.Pos()
				}
				if valueSpec.End() < variable.Pos() {
					previousEnd = valueSpec.End()
					continue
				}
				for _, group := range file.Comments {
					if group.Pos() > previousEnd && group.End() <= specStart && commentGroupHasGoEmbed(group) {
						return true
					}
				}
				return false
			}
			return false
		}
	}
	return false
}

func commentGroupHasGoEmbed(group *ast.CommentGroup) bool {
	if group == nil {
		return false
	}
	for _, comment := range group.List {
		if strings.HasPrefix(strings.TrimSpace(comment.Text), "//go:embed") {
			return true
		}
	}
	return false
}

// cryptoFunctionScope is a function enclosing the position the walk is at:
// a declared function, a function literal, or the body of a range-over-func
// loop. symbol is the name the call graph gives that function, which is the
// anchor a consumer joins by, and is empty when it cannot be derived. end is
// the position just past the function, and anonymous counts the literals
// numbered inside it so far.
type cryptoFunctionScope struct {
	symbol    string
	end       token.Pos
	anonymous int
}

// cryptoAnonymousScope opens the scope of an anonymous function. The call
// graph names it after the function that holds it, parent$N with N counting
// that parent's anonymous functions in source order, nested ones as
// parent$N$M. A literal outside every declared function belongs to the
// package initializer and takes its number from packageLiterals, because
// the initializer numbers its literals in the package's initialization
// order across files, not in one file's source order.
func cryptoAnonymousScope(pkg *packages.Package, functions []cryptoFunctionScope, lit *ast.FuncLit, packageLiterals map[*ast.FuncLit]int, end token.Pos) cryptoFunctionScope {
	if len(functions) == 0 {
		if index := packageLiterals[lit]; index > 0 {
			return cryptoFunctionScope{symbol: pkg.PkgPath + ".init$" + strconv.Itoa(index), end: end}
		}
		return cryptoFunctionScope{end: end}
	}
	parent := &functions[len(functions)-1]
	if parent.symbol == "" {
		return cryptoFunctionScope{end: end}
	}
	parent.anonymous++
	return cryptoFunctionScope{symbol: parent.symbol + "$" + strconv.Itoa(parent.anonymous), end: end}
}

// cryptoPackageLiterals numbers the function literals of the package-level
// variable initializers the way the package initializer does: in the type
// checker's initialization order, and within one initializer in source
// order. Literals nested in another literal are numbered under that one.
func cryptoPackageLiterals(pkg *packages.Package) map[*ast.FuncLit]int {
	literals := map[*ast.FuncLit]int{}
	if pkg == nil || pkg.TypesInfo == nil {
		return literals
	}
	count := 0
	for _, initializer := range pkg.TypesInfo.InitOrder {
		ast.Inspect(initializer.Rhs, func(n ast.Node) bool {
			lit, ok := n.(*ast.FuncLit)
			if !ok {
				return true
			}
			count++
			literals[lit] = count
			return false
		})
	}
	return literals
}

// rangeOverFunc reports whether a range statement iterates a function, whose
// loop body Go compiles into an anonymous function.
func rangeOverFunc(pkg *packages.Package, expr ast.Expr) bool {
	if pkg.TypesInfo == nil || expr == nil {
		return false
	}
	t := pkg.TypesInfo.TypeOf(expr)
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

// cryptoInitIndices numbers the package's declared init functions the way
// the call graph names them: init#N across the package's files in file
// order.
func cryptoInitIndices(pkg *packages.Package) map[*ast.FuncDecl]int {
	indices := map[*ast.FuncDecl]int{}
	if pkg == nil {
		return indices
	}
	count := 0
	for _, file := range pkg.Syntax {
		if file == nil {
			continue
		}
		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok || funcDecl.Recv != nil || funcDecl.Name == nil || funcDecl.Name.Name != "init" {
				continue
			}
			count++
			indices[funcDecl] = count
		}
	}
	return indices
}

// cryptoDeclSymbol names a declared function the way the call graph names
// its nodes: pkg/path.Name for a function, (pkg/path.Type).Name for a
// method with the receiver rendered across packages and no package prefix
// of its own, and pkg/path.init#N for a declared init function.
func cryptoDeclSymbol(pkg *packages.Package, decl *ast.FuncDecl, initIndex int) string {
	if decl == nil || decl.Name == nil {
		return ""
	}
	name := decl.Name.Name
	if decl.Recv != nil && len(decl.Recv.List) > 0 {
		recvType := decl.Recv.List[0].Type
		if pkg.TypesInfo != nil {
			if recv := pkg.TypesInfo.TypeOf(recvType); recv != nil {
				return "(" + types.TypeString(recv, types.RelativeTo(nil)) + ")." + name
			}
		}
		if text := types.ExprString(recvType); text != "" {
			return "(" + text + ")." + name
		}
	}
	if name == "init" && initIndex > 0 {
		return pkg.PkgPath + ".init#" + strconv.Itoa(initIndex)
	}
	return pkg.PkgPath + "." + name
}

func (a *Analyzer) cryptoClassificationForSelector(pkg *packages.Package, sel *ast.SelectorExpr, calls map[*ast.Ident]*ast.CallExpr) (cryptoClassification, bool) {
	obj := pkg.TypesInfo.Uses[sel.Sel]
	if obj == nil || obj.Pkg() == nil {
		return cryptoClassification{}, false
	}
	symbol := obj.Pkg().Path() + "." + obj.Name()
	if class, ok := cryptoCatalogRow(obj, symbol); ok {
		return refineCryptoClassification(pkg, symbol, calls[sel.Sel], class), true
	}
	return cryptoClassification{}, false
}

// cryptoCatalogRow is the catalog row of a function or method. A row that
// names the receiver type of a method comes before the row of the bare symbol.
func cryptoCatalogRow(obj types.Object, symbol string) (cryptoClassification, bool) {
	function, ok := obj.(*types.Func)
	if !ok {
		return cryptoClassification{}, false
	}
	if class, ok := cryptoSymbolCatalog[receiverSymbol(function)]; ok {
		return class, true
	}
	class, ok := cryptoSymbolCatalog[symbol]
	return class, ok
}

// receiverSymbol names a method with its receiver type,
// crypto/x509.Certificate.Verify, and is empty for a function.
func receiverSymbol(obj types.Object) string {
	function, ok := obj.(*types.Func)
	if !ok {
		return ""
	}
	signature, ok := function.Type().(*types.Signature)
	if !ok || signature.Recv() == nil {
		return ""
	}
	receiver, ok := namedTypePath(signature.Recv().Type())
	if !ok {
		return ""
	}
	return receiver + "." + function.Name()
}

func (a *Analyzer) addCryptoClassification(crypto *model.CryptoEvidence, pkg *packages.Package, node ast.Node, class cryptoClassification, function string, seenAssets map[string]bool, seenOperations map[string]bool, seenMaterials map[string]bool, seenProtocols map[string]bool, seenFindings map[string]bool) {
	r := a.nodeRange(node)
	usageScope := fileRole(r.Start.Filename)
	symbol := firstNonEmptyCrypto(class.symbol, cryptoNodeSymbol(pkg, node))
	// A certificate record names no algorithm; the signing key's record does.
	argument := class.argument
	if class.assetType == "certificate" {
		argument = model.AlgorithmArgument{}
	}
	assetID := ""
	operationID := ""
	materialID := ""
	if class.assetType == "algorithm" && class.name != "" {
		// The asset is one record per algorithm per enclosing function, so
		// a consumer joins every use to the call graph at function grain;
		// cdxgen merges the records back into one component.
		asset := model.CryptoAsset{ID: stableID("crypto-asset", class.assetType, class.name, class.primitive, class.oid, function), Name: class.name, AssetType: class.assetType, Primitive: class.primitive, Strength: class.strength, Standard: class.standard, OID: class.oid, PackagePath: pkg.PkgPath, Symbol: symbol, Function: function, UsageScope: usageScope, Range: r, Properties: copyProperties(class.properties), AlgorithmArgument: argument}
		appendCryptoAsset(crypto, seenAssets, asset)
		assetID = asset.ID
	} else if class.assetType == "certificate" {
		asset := model.CryptoAsset{ID: stableID("crypto-asset", class.assetType, class.name, function), Name: class.name, AssetType: class.assetType, PackagePath: pkg.PkgPath, Symbol: symbol, Function: function, UsageScope: usageScope, Range: r}
		appendCryptoAsset(crypto, seenAssets, asset)
		assetID = asset.ID
	} else if class.assetType == "related-crypto-material" && class.materialType != "" {
		materialID = a.addCryptoMaterial(crypto, seenMaterials, pkg, node, class.materialType, firstNonEmptyCrypto(class.name, class.materialType), symbol)
		for i := len(crypto.Materials) - 1; i >= 0; i-- {
			if crypto.Materials[i].ID == materialID {
				crypto.Materials[i].AlgorithmArgument = argument
				break
			}
		}
		// The parameter set a parsed key states, where the call proves it.
		if set := class.properties["parameterSet"]; set != "" {
			for i := range crypto.Materials {
				if crypto.Materials[i].ID == materialID {
					crypto.Materials[i].Properties = map[string]string{"algorithm": set, "parameterSet": set}
				}
			}
		}
	}
	if class.protocolType != "" {
		protocol := model.CryptoProtocol{ID: stableID("crypto-protocol", class.protocolType, class.protocolVersion), Name: firstNonEmptyCrypto(class.protocolName, class.name, strings.ToUpper(class.protocolType)), Type: class.protocolType, Version: class.protocolVersion, PackagePath: pkg.PkgPath, Symbol: symbol, UsageScope: usageScope, Range: r}
		appendCryptoProtocol(crypto, seenProtocols, protocol)
	}
	if class.operationType != "" {
		op := model.CryptoOperation{ID: stableID(pkg.ID, "crypto-operation", class.operationType, firstNonEmptyCrypto(class.name, class.protocolType), r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), OperationType: class.operationType, Algorithm: class.name, AssetID: assetID, PackagePath: pkg.PkgPath, Symbol: symbol, Function: function, UsageScope: usageScope, Range: r, Properties: copyProperties(class.properties), AlgorithmArgument: argument}
		appendCryptoOperation(crypto, seenOperations, op)
		operationID = op.ID
	}
	if class.materialType != "" && materialID == "" {
		materialID = a.addKeyMaterial(crypto, seenMaterials, pkg, node, class, assetID, symbol)
	}
	if class.ruleID != "" {
		finding := model.CryptoFinding{ID: stableID(pkg.ID, class.ruleID, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), RuleID: class.ruleID, Severity: class.severity, Confidence: "type-resolved", Summary: class.summary, Recommendation: class.recommendation, PackagePath: pkg.PkgPath, UsageScope: usageScope, AssetID: assetID, OperationID: operationID, MaterialID: materialID, Range: r, AlgorithmArgument: argument}
		appendCryptoFinding(crypto, seenFindings, finding)
	}
}

// addKeyMaterial records the key or secret a catalog use makes, tied to the
// algorithm it belongs to and to the size or curve that use proved. Two
// algorithms at one place are two keys.
func (a *Analyzer) addKeyMaterial(crypto *model.CryptoEvidence, seen map[string]bool, pkg *packages.Package, node ast.Node, class cryptoClassification, assetID string, symbol string) string {
	r := a.nodeRange(node)
	properties := copyProperties(class.properties)
	if assetID != "" && class.assetType == "algorithm" {
		if properties == nil {
			properties = map[string]string{}
		}
		properties["algorithm"], properties["assetId"] = class.name, assetID
	}
	material := model.CryptoMaterial{ID: stableID(pkg.ID, "crypto-material", class.materialType, class.name, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), Type: class.materialType, Name: class.materialType, PackagePath: pkg.PkgPath, Symbol: symbol, UsageScope: fileRole(r.Start.Filename), Range: r, Properties: properties, AlgorithmArgument: class.argument}
	appendCryptoMaterial(crypto, seen, material)
	return material.ID
}
func (a *Analyzer) addCryptoMaterial(crypto *model.CryptoEvidence, seen map[string]bool, pkg *packages.Package, node ast.Node, materialType string, name string, symbol string) string {
	r := a.nodeRange(node)
	material := model.CryptoMaterial{ID: stableID(pkg.ID, "crypto-material", materialType, name, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), Type: materialType, Name: name, PackagePath: pkg.PkgPath, Symbol: symbol, UsageScope: fileRole(r.Start.Filename), Range: r}
	appendCryptoMaterial(crypto, seen, material)
	return material.ID
}
func (a *Analyzer) addLiteralCryptoMaterials(crypto *model.CryptoEvidence, pkg *packages.Package, names []*ast.Ident, values []ast.Expr, seenMaterials map[string]bool, seenFindings map[string]bool) {
	for i, name := range names {
		if name == nil || i >= len(values) || !containsStringLiteral(values[i]) {
			continue
		}
		materialType := materialTypeFromName(name.Name)
		if materialType == "" {
			continue
		}
		materialID := a.addCryptoMaterial(crypto, seenMaterials, pkg, name, materialType, name.Name, "literal")
		r := a.nodeRange(name)
		finding := model.CryptoFinding{ID: stableID(pkg.ID, "GOLEM-CRYPTO-LITERAL-MATERIAL", name.Name, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), RuleID: "GOLEM-CRYPTO-LITERAL-MATERIAL", Severity: "medium", Confidence: "name-and-literal", Summary: "Potential hardcoded cryptographic material indicator detected. The literal value is intentionally not emitted.", Recommendation: "Load cryptographic material from a managed secret store or protected file and avoid committing secret-bearing literals.", PackagePath: pkg.PkgPath, UsageScope: fileRole(r.Start.Filename), MaterialID: materialID, Range: r, Properties: map[string]string{"indicator": materialType}}
		appendCryptoFinding(crypto, seenFindings, finding)
	}
}

func containsStringLiteral(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			found = true
			return false
		}
		return true
	})
	return found
}
func materialTypeFromName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "private") && strings.Contains(lower, "key"):
		return "private-key"
	case strings.Contains(lower, "public") && strings.Contains(lower, "key"):
		return "public-key"
	case strings.Contains(lower, "secret"):
		return "shared-secret"
	case strings.Contains(lower, "password") || strings.Contains(lower, "passwd"):
		return "password"
	case strings.Contains(lower, "token"):
		return "token"
	case strings.Contains(lower, "credential"):
		return "credential"
	case lower == "iv" || strings.Contains(lower, "nonce"):
		return "nonce"
	case strings.Contains(lower, "salt"):
		return "salt"
	case strings.Contains(lower, "key"):
		return "key"
	}
	return ""
}
func cryptoNodeSymbol(pkg *packages.Package, node ast.Node) string {
	name, ok := node.(*ast.Ident)
	if sel, isSelector := node.(*ast.SelectorExpr); isSelector {
		name, ok = sel.Sel, true
	}
	if ok && pkg.TypesInfo != nil {
		if obj := pkg.TypesInfo.Uses[name]; obj != nil && obj.Pkg() != nil {
			return obj.Pkg().Path() + "." + obj.Name()
		}
	}
	return ""
}
func appendCryptoLibrary(crypto *model.CryptoEvidence, seen map[string]bool, value model.CryptoLibrary) {
	if !seen[value.ID] {
		seen[value.ID] = true
		crypto.Libraries = append(crypto.Libraries, value)
	}
}
func appendCryptoAsset(crypto *model.CryptoEvidence, seen map[string]bool, value model.CryptoAsset) {
	if !seen[value.ID] {
		seen[value.ID] = true
		crypto.Assets = append(crypto.Assets, value)
	}
}
func appendCryptoOperation(crypto *model.CryptoEvidence, seen map[string]bool, value model.CryptoOperation) {
	if !seen[value.ID] {
		seen[value.ID] = true
		crypto.Operations = append(crypto.Operations, value)
	}
}
func appendCryptoMaterial(crypto *model.CryptoEvidence, seen map[string]bool, value model.CryptoMaterial) {
	if !seen[value.ID] {
		seen[value.ID] = true
		crypto.Materials = append(crypto.Materials, value)
	}
}
func appendCryptoProtocol(crypto *model.CryptoEvidence, seen map[string]bool, value model.CryptoProtocol) {
	if !seen[value.ID] {
		seen[value.ID] = true
		crypto.Protocols = append(crypto.Protocols, value)
	}
}
func appendCryptoFinding(crypto *model.CryptoEvidence, seen map[string]bool, value model.CryptoFinding) {
	if !seen[value.ID] {
		seen[value.ID] = true
		crypto.Findings = append(crypto.Findings, value)
	}
}
func mergeCryptoEvidence(dst *model.CryptoEvidence, src *model.CryptoEvidence) *model.CryptoEvidence {
	if src == nil {
		return dst
	}
	if dst == nil {
		dst = &model.CryptoEvidence{}
	}
	libraries := map[string]bool{}
	assets := map[string]bool{}
	operations := map[string]bool{}
	materials := map[string]bool{}
	protocols := map[string]bool{}
	findings := map[string]bool{}
	for _, value := range dst.Libraries {
		libraries[value.ID] = true
	}
	for _, value := range dst.Assets {
		assets[value.ID] = true
	}
	for _, value := range dst.Operations {
		operations[value.ID] = true
	}
	for _, value := range dst.Materials {
		materials[value.ID] = true
	}
	for _, value := range dst.Protocols {
		protocols[value.ID] = true
	}
	for _, value := range dst.Findings {
		findings[value.ID] = true
	}
	for _, value := range src.Libraries {
		appendCryptoLibrary(dst, libraries, value)
	}
	for _, value := range src.Assets {
		appendCryptoAsset(dst, assets, value)
	}
	for _, value := range src.Operations {
		appendCryptoOperation(dst, operations, value)
	}
	for _, value := range src.Materials {
		appendCryptoMaterial(dst, materials, value)
	}
	for _, value := range src.Protocols {
		appendCryptoProtocol(dst, protocols, value)
	}
	for _, value := range src.Findings {
		appendCryptoFinding(dst, findings, value)
	}
	if len(src.Properties) > 0 || len(dst.Properties) > 0 {
		properties := map[string]string{}
		for key, value := range dst.Properties {
			properties[key] = value
		}
		for key, value := range src.Properties {
			if existing, ok := properties[key]; ok && existing != value {
				properties[key] = mergePropertyValues(existing, value, key)
				continue
			}
			properties[key] = value
		}
		dst.Properties = properties
	}
	return dst
}

// mergePropertyValues joins two reports' values for one property key. The
// :sources lists join with ";", every other property with ","; duplicates
// go, and the order is sorted so the result does not depend on the merge
// order.
func mergePropertyValues(existing, value, key string) string {
	separator := ","
	if strings.HasSuffix(key, ":sources") {
		separator = ";"
	}
	seen := map[string]bool{}
	for _, part := range append(strings.Split(existing, separator), strings.Split(value, separator)...) {
		seen[part] = true
	}
	return strings.Join(sortedStrings(keysOf(seen)), separator)
}
func sortCryptoEvidence(crypto *model.CryptoEvidence) {
	if crypto == nil {
		return
	}
	sort.Slice(crypto.Libraries, func(i, j int) bool { return crypto.Libraries[i].ID < crypto.Libraries[j].ID })
	sort.Slice(crypto.Assets, func(i, j int) bool { return crypto.Assets[i].ID < crypto.Assets[j].ID })
	sort.Slice(crypto.Operations, func(i, j int) bool { return crypto.Operations[i].ID < crypto.Operations[j].ID })
	sort.Slice(crypto.Materials, func(i, j int) bool { return crypto.Materials[i].ID < crypto.Materials[j].ID })
	sort.Slice(crypto.Protocols, func(i, j int) bool { return crypto.Protocols[i].ID < crypto.Protocols[j].ID })
	sort.Slice(crypto.Findings, func(i, j int) bool { return crypto.Findings[i].ID < crypto.Findings[j].ID })
}
func firstNonEmptyCrypto(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
