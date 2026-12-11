package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// certEntry is one certificate entry of a file or container, in one of three
// states (see lenient.go):
//
//   - parsed: cert is set, issues is empty;
//   - lenient: crypto/x509 refused it (cert is nil, issues says why) but the
//     structural walk succeeded (lenient is set);
//   - unreadable: neither (unreadable is true); only sha256 is known.
//
// A certificate that crypto/x509 accepted but that had bytes after it inside
// one PEM block or keystore entry keeps cert and gets the issue
// "trailing-data".
type certEntry struct {
	cert       *x509.Certificate
	lenient    *lenientCert
	issues     []string
	sha256     string
	unreadable bool
	// trustAcceptedPurposes and trustRejectedPurposes come from the OpenSSL
	// X509_CERT_AUX trust and reject lists of a "TRUSTED CERTIFICATE" PEM
	// block; empty for ordinary certificates.
	trustAcceptedPurposes []string
	trustRejectedPurposes []string
}

// parse issue codes. They are fixed strings: crypto/x509's messages can embed
// certificate content (a SAN URI with credentials in it, for one), so no
// parser message ever reaches the report.
const (
	issueRSAParametersNotNull = "rsa-parameters-not-null"
	issueRSAExponentRange     = "rsa-exponent-out-of-range"
	issueRSAExponentSign      = "rsa-exponent-not-positive"
	issueRSAModulusSign       = "rsa-modulus-not-positive"
	issueInvalidPublicKey     = "invalid-public-key"
	issueECUnsupportedCurve   = "ec-unsupported-curve"
	issueECExplicit           = "ec-explicit-parameters"
	issueECCompressed         = "ec-compressed-point"
	issueECInvalidPoint       = "ec-invalid-point"
	issueInvalidNameString    = "invalid-name-string"
	issueDuplicateExtension   = "duplicate-extension:"
	issueInvalidExtension     = "invalid-extension:"
	issueMalformedSerial      = "malformed-serial"
	issueInvalidVersion       = "invalid-version"
	issueMalformedValidity    = "malformed-validity"
	issueSignatureMismatch    = "signature-algorithm-mismatch"
	issueTrailingData         = "trailing-data"
	issueNonDER               = "non-der-encoding"
	issueMalformedEncoding    = "malformed-encoding"
	issueRejected             = "rejected"
	// RFC 9881 section 8.3: a HashML-DSA key OID in a certificate.
	issueHashMLDSAKey = "hash-ml-dsa-key-in-certificate"
)

var pointNotOnCurve = regexp.MustCompile(`^P\d+ point not on curve`)

// refusalCodes maps the start of crypto/x509's error text to a parse issue
// code. This is the one place the two meet: a Go upgrade that rewords an error
// shows up as "rejected" in the fixture tests, which pin the code of every
// refusal. The match is on the start of the message only, because messages
// that embed certificate content (a SAN URI) put it after a fixed prefix.
var refusalCodes = []struct{ prefix, code string }{
	{"x509: RSA key missing NULL parameters", issueRSAParametersNotNull},
	{"x509: invalid RSA public key", issueInvalidPublicKey},
	{"x509: invalid RSA modulus", issueInvalidPublicKey},
	{"x509: invalid RSA public exponent", issueRSAExponentRange},
	{"x509: RSA public exponent is not a positive number", issueRSAExponentSign},
	{"x509: RSA modulus is not a positive number", issueRSAModulusSign},
	{"x509: malformed subjectPublicKey", issueInvalidPublicKey},
	{"x509: Ed25519 key encoded with illegal parameters", issueInvalidPublicKey},
	{"x509: wrong Ed25519 public key size", issueInvalidPublicKey},
	{"x509: X25519 key encoded with illegal parameters", issueInvalidPublicKey},
	{"x509: ML-DSA key encoded with illegal parameters", issueInvalidPublicKey},
	{"x509: unsupported ML-DSA parameters", issueInvalidPublicKey},
	{"mldsa: invalid public key length", issueInvalidPublicKey},
	{"x509: invalid DSA public key", issueInvalidPublicKey},
	{"x509: invalid DSA parameters", issueInvalidPublicKey},
	{"x509: zero or negative DSA parameter", issueInvalidPublicKey},
	{"x509: unsupported elliptic curve", issueECUnsupportedCurve},
	{"x509: invalid ECDSA parameters", issueECExplicit},
	{"ecdsa: invalid uncompressed public key", issueECCompressed},
	{"x509: invalid RDNSequence", issueInvalidNameString},
	{"x509: malformed serial number", issueMalformedSerial},
	{"x509: invalid version", issueInvalidVersion},
	{"x509: malformed GeneralizedTime", issueMalformedValidity},
	{"x509: malformed UTCTime", issueMalformedValidity},
	{"x509: inner and outer signature algorithm identifiers don't match", issueSignatureMismatch},
	{"x509: trailing data", issueTrailingData},
}

// classifyRefusal turns crypto/x509's refusal of a walkable certificate into
// parse issue codes.
func classifyRefusal(l *lenientCert, refusal error) []string {
	issues := classifyRefusalCodes(l, refusal)
	for _, issue := range issues {
		if issue == issueInvalidExtension+sanOID || issue == issueDuplicateExtension+sanOID {
			l.sanRefused = true
		}
	}
	return issues
}

func classifyRefusalCodes(l *lenientCert, refusal error) []string {
	if l.ber {
		return []string{issueNonDER}
	}
	message := refusal.Error()
	// The message for an exponent that is not a minimal INTEGER is the one
	// for an exponent wider than an int; the key says which it is.
	if strings.HasPrefix(message, "x509: invalid RSA public exponent") && l.key.exponentNonMinimal {
		return []string{issueInvalidPublicKey}
	}
	for _, entry := range refusalCodes {
		if strings.HasPrefix(message, entry.prefix) {
			return []string{entry.code}
		}
	}
	if pointNotOnCurve.MatchString(message) {
		return []string{issueECInvalidPoint}
	}
	if strings.HasPrefix(message, "x509: certificate contains duplicate extension") {
		if oid, ok := l.duplicateExtension(); ok {
			return []string{issueDuplicateExtension + oid}
		}
	}
	// What is left is a damaged extension (each has its own message, most
	// with content in it). The extension is found by removing them one at a
	// time and parsing again, not by reading the message.
	if oid, ok := l.damagedExtension(); ok {
		return []string{issueInvalidExtension + oid}
	}
	return []string{issueRejected}
}

func (c *lenientCert) duplicateExtension() (string, bool) {
	seen := map[string]bool{}
	for _, extension := range c.extensions {
		if seen[extension.oid] {
			return extension.oid, true
		}
		seen[extension.oid] = true
	}
	return "", false
}

// maxExtensionSearch bounds the extensions tried by damagedExtension.
const maxExtensionSearch = 64

// damagedExtension finds the extension crypto/x509 refuses: the one whose
// removal makes the certificate parse. It re-assembles the certificate with
// DER lengths from the raw spans the walk already has, so it needs no parser
// message.
func (c *lenientCert) damagedExtension() (string, bool) {
	if c.extensionsIndex < 0 || !c.extensionsOK || len(c.extensions) == 0 || len(c.extensions) > maxExtensionSearch {
		return "", false
	}
	for skip, extension := range c.extensions {
		if _, err := x509Parse(c.withoutExtension(skip)); err == nil {
			return extension.oid, true
		}
	}
	return "", false
}

func (c *lenientCert) withoutExtension(skip int) []byte {
	var kept [][]byte
	for index, extension := range c.extensions {
		if index != skip {
			kept = append(kept, extension.full)
		}
	}
	var children [][]byte
	for index, child := range c.tbsChildren {
		switch {
		case index != c.extensionsIndex:
			children = append(children, child.full)
		case len(kept) > 0:
			children = append(children, encodeDERElement(0xa3, encodeDERElement(0x30, kept...)))
		}
	}
	tbs := encodeDERElement(0x30, children...)
	return encodeDERElement(0x30, tbs, c.sigAlg, c.sigFull)
}

// newCertEntry reads one certificate entry from blob. stored is what the
// entry looks like as stored, the identity of an entry that cannot be read
// (the PEM block text, or the bytes of a binary entry). flagTrailing makes
// bytes after the Certificate an issue (inside a PEM block or a keystore
// entry), as opposed to a DER file where they are not part of the
// certificate. rest is what follows the certificate.
func newCertEntry(blob, stored []byte, flagTrailing bool) (certEntry, []byte) {
	lenient, rest, err := walkCertificate(blob)
	if err != nil {
		// The walk is stricter than crypto/x509 in a few places (an OID over
		// the length bound, for one). A certificate crypto/x509 parses is
		// never left unreadable.
		if outer, outerRest, tlvErr := readTLV(blob); tlvErr == nil {
			if cert, parseErr := x509Parse(outer.full); parseErr == nil {
				entry := certEntry{cert: cert, sha256: sha256SumHex(outer.full)}
				if flagTrailing && len(outerRest) > 0 {
					entry.issues = append(entry.issues, issueTrailingData)
				}
				return entry, outerRest
			}
		}
		return unreadableEntry(stored), nil
	}
	entry := certEntry{lenient: lenient, sha256: sha256SumHex(lenient.raw)}
	cert, parseErr := x509Parse(lenient.raw)
	if parseErr == nil {
		entry.cert = cert
	} else {
		entry.issues = classifyRefusal(lenient, parseErr)
	}
	if flagTrailing && len(rest) > 0 {
		entry.issues = append(entry.issues, issueTrailingData)
	}
	return entry, rest
}

func unreadableEntry(stored []byte) certEntry {
	return certEntry{unreadable: true, sha256: sha256SumHex(stored), issues: []string{issueMalformedEncoding}}
}

// readable reports whether the entry gives identity beyond its hash.
func (e certEntry) readable() bool { return !e.unreadable }

// material builds the report material of an entry. position is the entry's
// 1-based place among the certificate entries of its file or container.
func (e certEntry) material(relPath string, position int) *trustMaterial {
	var material *trustMaterial
	switch {
	case e.cert != nil:
		material = buildCertificateFields(e.cert)
		setCertificateName(material, e.cert, relPath)
	case e.lenient != nil:
		material = buildLenientFields(e.lenient)
		material.Name = lenientCertificateName(e.lenient.subject, relPath)
	default:
		notReadable := false
		material = &trustMaterial{
			Kind:        "certificate",
			Name:        unreadableCertificateName(relPath, position),
			Fingerprint: strings.ToUpper(e.sha256),
			Format:      "X.509",
			CertSHA256:  e.sha256,
			Readable:    &notReadable,
		}
	}
	material.ParseIssues = sortedCopy(e.issues)
	material.TrustAcceptedPurposes = e.trustAcceptedPurposes
	material.TrustRejectedPurposes = e.trustRejectedPurposes
	return material
}

// certNode is what issuer linking needs of a certificate, whether crypto/x509
// parsed it or the walk read it.
type certNode struct {
	rawSubject, rawIssuer []byte
	tbs, signature        []byte
	sigAlgo               x509.SignatureAlgorithm
	// sigOID is the dotted signature algorithm OID of the certificate the
	// node came from, the algorithm a signature made by this node names.
	// keyBody is the SubjectPublicKeyInfo BIT STRING content, which the
	// routed verifiers of pqverify.go read the raw post-quantum and SM2
	// keys out of.
	sigOID  string
	keyBody []byte
	// pub verifies signatures made by this certificate's key; nil when no
	// key can be built (an unsupported curve, an oversized exponent).
	pub      crypto.PublicKey
	ski, aki []byte
	lenient  bool
}

func nodeOfCert(cert *x509.Certificate) *certNode {
	key := parseSPKI(cert.RawSubjectPublicKeyInfo)
	return &certNode{
		rawSubject: cert.RawSubject,
		rawIssuer:  cert.RawIssuer,
		tbs:        cert.RawTBSCertificate,
		signature:  cert.Signature,
		sigAlgo:    cert.SignatureAlgorithm,
		sigOID:     signatureAlgorithmOID(cert),
		keyBody:    key.keyBody,
		pub:        cert.PublicKey,
		ski:        cert.SubjectKeyId,
		aki:        cert.AuthorityKeyId,
	}
}

func nodeOfLenient(l *lenientCert) *certNode {
	return &certNode{
		rawSubject: l.subjectRaw,
		rawIssuer:  l.issuerRaw,
		tbs:        l.tbs,
		signature:  l.signature,
		sigAlgo:    signatureAlgorithmByOID[l.sigAlgOID],
		sigOID:     l.sigAlgOID,
		keyBody:    l.key.keyBody,
		pub:        l.key.pub,
		ski:        l.subjectKeyID(),
		aki:        l.authorityKeyID(),
		lenient:    true,
	}
}

// check verifies a signature made by this certificate's key. Post-quantum
// and GM algorithms route through pqverify.go; classical ones through
// CheckSignature, a stand-in certificate that carries only the key: it
// allows SHA-1 and does not look at CA constraints, which is what "signed
// by this key" means. sigOID is the OID the signed certificate states and
// sigAlgo the algorithm crypto/x509 mapped for that same certificate (its
// own in nodeSelfSigned, the child's in linkIssuers), so RSASSA-PSS,
// whose parameters the OID alone does not state, resolves from the
// certificate that carries the signature and not from the node whose key
// verifies it.
func (n *certNode) check(sigOID string, sigAlgo x509.SignatureAlgorithm, signed, signature []byte) error {
	if alg, ok := pqSigAlgByOID[sigOID]; ok {
		return pqVerify(alg, n, signed, signature)
	}
	algo := signatureAlgorithmByOID[sigOID]
	if algo == x509.UnknownSignatureAlgorithm {
		algo = sigAlgo
	}
	if algo == x509.UnknownSignatureAlgorithm || n.pub == nil {
		return x509.ErrUnsupportedAlgorithm
	}
	return (&x509.Certificate{PublicKey: n.pub}).CheckSignature(algo, signed, signature)
}

// uncheckable reports whether a failed check failed only because the
// signature cannot be checked, not because it is wrong. For a lenient
// certificate the key was built here, so any error that is not a plain
// verification failure also counts (a key size crypto/rsa refuses to use).
func (n *certNode) uncheckable(err error) bool {
	if signatureUncheckable(err) {
		return true
	}
	if !n.lenient || err == nil {
		return false
	}
	return !errors.Is(err, rsa.ErrVerification) && !strings.Contains(err.Error(), "verification failure")
}

// keyIDsChain reports whether child's authority key identifier, when it has
// one, names parent's subject key identifier.
func nodeKeyIDsChain(child, parent *certNode) bool {
	return len(child.aki) == 0 || bytes.Equal(child.aki, parent.ski)
}

// nodeSelfSigned follows the rule certificateSelfSigned documents, on a node.
func nodeSelfSigned(node *certNode) (selfSigned, unverified bool) {
	if !bytes.Equal(node.rawSubject, node.rawIssuer) {
		return false, false
	}
	// parent and child are the same certificate, so the "parent" side of the
	// check is the node itself.
	switch err := node.check(node.sigOID, node.sigAlgo, node.tbs, node.signature); {
	case err == nil:
		return true, false
	case node.uncheckable(err) && nodeKeyIDsChain(node, node):
		return true, true
	}
	return false, false
}

// sigAlgorithmName is the report name of a signature algorithm OID for a
// lenient certificate: the post-quantum name, Go's name when the algorithm is
// one it knows, else the dotted OID.
func lenientSignatureAlgorithmName(oid string) string {
	if pq, ok := pqAlgorithmName(oid); ok {
		return pq
	}
	if name, ok := signatureAlgorithmNamesByOID[oid]; ok {
		return name
	}
	if algo, ok := signatureAlgorithmByOID[oid]; ok {
		return algo.String()
	}
	return oid
}

// buildLenientFields fills the report-2 identity fields of a certificate the
// walk read, as far as the walk could read each of them.
func buildLenientFields(l *lenientCert) *trustMaterial {
	certSHA := sha256SumHex(l.raw)
	node := nodeOfLenient(l)
	selfSigned, unverified := nodeSelfSigned(node)
	isCA, pathLen, _ := l.basicConstraints()
	subject, _ := renderName(l.subject)
	issuer, _ := renderName(l.issuer)
	dnsNames := l.dnsNames()
	material := &trustMaterial{
		node:                  node,
		Kind:                  "certificate",
		Algorithm:             l.key.algorithm,
		KeyStrength:           l.key.bits,
		Fingerprint:           strings.ToUpper(certSHA),
		Subject:               subject,
		Issuer:                issuer,
		Format:                "X.509",
		CertSHA256:            certSHA,
		SPKISHA256:            sha256SumHex(l.spki),
		SPKISHA256Base64:      base64.StdEncoding.EncodeToString(sha256SumBytes(l.spki)),
		CertVersion:           l.version,
		IsCA:                  &isCA,
		SelfSigned:            &selfSigned,
		SelfSignedUnverified:  unverified,
		Role:                  lenientRole(isCA, l.version, selfSigned),
		PathLen:               pathLen,
		KeyName:               l.key.name,
		KeyBits:               l.key.bits,
		KeyAlgorithmOid:       l.key.oid,
		KeyParameterSet:       l.key.parameterSet,
		KeyUsage:              l.keyUsage(),
		ExtKeyUsage:           l.extKeyUsage(),
		RSAPublicExponent:     l.key.rsaPublicExponent(),
		SubjectKeyId:          hex.EncodeToString(node.ski),
		AuthorityKeyId:        hex.EncodeToString(node.aki),
		SignatureAlgorithm:    lenientSignatureAlgorithmName(l.sigAlgOID),
		SignatureAlgorithmOid: l.sigAlgOID,
		DNSNames:              truncateStrings(dnsNames, dnsNamesLimit),
		DNSNamesTruncated:     len(dnsNames) > dnsNamesLimit,
		HasNameConstraints:    l.extension("2.5.29.30") != nil,
	}
	if l.serial != nil {
		material.Serial = l.serial.String()
		material.SerialHex = fmt.Sprintf("%x", l.serial)
	}
	if l.hasNotBefore {
		material.CreatedAt = l.notBefore.UTC().Format(time.RFC3339)
	}
	if l.hasNotAfter {
		material.ExpiresAt = l.notAfter.UTC().Format(time.RFC3339)
	}
	return material
}

// lenientRole mirrors certificateRole for a certificate with no parsed form.
func lenientRole(isCA bool, version int, selfSigned bool) string {
	switch {
	case selfSigned && (isCA || version == 1):
		return "root"
	case isCA:
		return "intermediate"
	default:
		return "leaf"
	}
}
