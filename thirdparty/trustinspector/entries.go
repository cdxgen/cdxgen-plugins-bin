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
	"slices"
	"strings"
	"time"
)

// certEntry is one certificate entry of a file or container, in one of three
// states (see lenient.go):
//
//   - parsed: crypto/x509 accepted it (cert is set);
//   - lenient: crypto/x509 refused it (cert is nil, issues says why) but the
//     structural walk succeeded (lenient is set);
//   - unreadable: neither (unreadable is true); only sha256 is known.
//
// A parsed certificate can have issues too, and keeps cert: "trailing-data"
// for bytes after it inside one PEM block or keystore entry, and the code of
// its public key when the key is unusable in a way crypto/x509 does not check
// (publicKeyIssue in keychecks.go). Whether a certificate was refused is
// therefore a question for cert, not for issues.
type certEntry struct {
	cert       *x509.Certificate
	lenient    *lenientCert
	issues     []string
	sha256     string
	unreadable bool
	// trustAcceptedPurposes and trustRejectedPurposes come from the OpenSSL
	// X509_CERT_AUX trust and reject lists of a "TRUSTED CERTIFICATE" PEM
	// block, or from the extensions a p11-kit file staples to the key; empty
	// for ordinary certificates.
	trustAcceptedPurposes []string
	trustRejectedPurposes []string
	// trust is what the file states about the certificate, when its format
	// can: a p11-kit file, or the reject list of a "TRUSTED CERTIFICATE".
	trust certTrust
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
	issueLowOrderKey          = "low-order-public-key"
	issueZeroKey              = "zero-public-key"
	issueECUnsupportedCurve   = "ec-unsupported-curve"
	issueECExplicit           = "ec-explicit-parameters"
	issueECCompressed         = "ec-compressed-point"
	issueECInvalidPoint       = "ec-invalid-point"
	issueInvalidNameString    = "invalid-name-string"
	issueDuplicateExtension   = "duplicate-extension:"
	issueInvalidExtension     = "invalid-extension:"
	issueExtensionCritical    = "malformed-extension-critical"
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

// refusalCode maps the start of one crypto/x509 message to a parse issue code.
type refusalCode struct {
	prefix, code string
	// beforeKey marks what crypto/x509 reads before the subjectPublicKey BIT
	// STRING. Such a refusal keeps its own code whatever the key looks like.
	beforeKey bool
}

// refusalCodes maps the start of crypto/x509's error text to a parse issue
// code. This is the one place the two meet: TestRefusalMessages produces each
// message with the toolchain's own parser, so a Go upgrade that rewords one
// fails there. The match is on the start of the message only, because messages
// that embed certificate content (a SAN URI) put it after a fixed prefix. The
// first entry that matches decides.
var refusalCodes = []refusalCode{
	{"x509: malformed version", issueInvalidVersion, true},
	{"x509: invalid version", issueInvalidVersion, true},
	{"x509: malformed serial number", issueMalformedSerial, true},
	{"x509: inner and outer signature algorithm identifiers don't match", issueSignatureMismatch, true},
	// The algorithm OID or the parameters, of the signature or of the key.
	{"x509: malformed OID", issueRejected, true},
	{"x509: malformed parameters", issueRejected, true},
	// crypto/x509 has the one message for the issuer and the subject.
	{"x509: malformed issuer", issueInvalidNameString, true},
	{"x509: invalid RDNSequence", issueInvalidNameString, true},
	{"x509: malformed validity", issueMalformedValidity, true},
	{"x509: unsupported time format", issueMalformedValidity, true},
	{"x509: malformed UTCTime", issueMalformedValidity, true},
	{"x509: malformed GeneralizedTime", issueMalformedValidity, true},
	{"x509: RSA key missing NULL parameters", issueRSAParametersNotNull, false},
	{"x509: invalid RSA public key", issueInvalidPublicKey, false},
	{"x509: invalid RSA modulus", issueInvalidPublicKey, false},
	{"x509: invalid RSA public exponent", issueRSAExponentRange, false},
	{"x509: RSA public exponent is not a positive number", issueRSAExponentSign, false},
	{"x509: RSA modulus is not a positive number", issueRSAModulusSign, false},
	{"x509: malformed subjectPublicKey", issueInvalidPublicKey, false},
	{"x509: Ed25519 key encoded with illegal parameters", issueInvalidPublicKey, false},
	{"x509: wrong Ed25519 public key size", issueInvalidPublicKey, false},
	{"x509: ML-DSA key encoded with illegal parameters", issueInvalidPublicKey, false},
	{"x509: invalid DSA public key", issueInvalidPublicKey, false},
	{"x509: invalid DSA parameters", issueInvalidPublicKey, false},
	{"x509: zero or negative DSA parameter", issueInvalidPublicKey, false},
	{"x509: unsupported elliptic curve", issueECUnsupportedCurve, false},
	{"x509: invalid ECDSA parameters", issueECExplicit, false},
	{"x509: malformed extension critical field", issueExtensionCritical, false},
	// classifyRefusalCodes appends the OID.
	{"x509: certificate contains duplicate extension", issueDuplicateExtension, false},
	// The rest of the structure: an Extension or the list of them, the
	// signature. No message about the content of an extension starts so.
	{"x509: malformed ", issueRejected, false},
	{"x509: trailing data", issueTrailingData, false},
}

// classifyRefusal turns crypto/x509's refusal of a walkable certificate into
// parse issue codes. keyIssue is invalid-public-key when publicKeyIssue says so
// of its key, else empty.
func classifyRefusal(l *lenientCert, refusal error, keyIssue string) []string {
	issues := classifyRefusalCodes(l, refusal, keyIssue)
	for _, issue := range issues {
		if issue == issueInvalidExtension+sanOID || issue == issueDuplicateExtension+sanOID {
			l.sanRefused = true
		}
	}
	return issues
}

func classifyRefusalCodes(l *lenientCert, refusal error, keyIssue string) []string {
	if l.ber {
		return []string{issueNonDER}
	}
	message := refusal.Error()
	var known refusalCode
	if index := slices.IndexFunc(refusalCodes, func(entry refusalCode) bool {
		return strings.HasPrefix(message, entry.prefix)
	}); index >= 0 {
		known = refusalCodes[index]
	}
	// The key is read before the extensions and the signature. With unused
	// bits, crypto/x509 refuses octets that are not in the certificate.
	if keyIssue != "" && !known.beforeKey {
		return []string{keyIssue}
	}
	if !strings.HasPrefix(message, "x509: ") {
		// The package of the key type refused the key. The key says why, not
		// the message, which differs by curve and by processor.
		return []string{l.key.refusedKeyCode()}
	}
	switch known.code {
	case issueRSAExponentRange:
		// The message for an exponent that is not a minimal INTEGER is the
		// one for an exponent wider than an int.
		if l.key.exponentNonMinimal {
			return []string{issueInvalidPublicKey}
		}
	case issueECExplicit:
		// The message for ECParameters is the one for parameters that are
		// absent, of another type or an OID that does not decode.
		if !l.key.explicitParameters {
			return []string{issueInvalidPublicKey}
		}
	case issueDuplicateExtension:
		if oid, ok := l.duplicateExtension(); ok {
			return []string{issueDuplicateExtension + oid}
		}
		return []string{issueRejected}
	case "":
		// What is left is the content of an extension (each has its own
		// message, most with content in it).
		if oid, ok := l.damagedExtension(); ok {
			return []string{issueInvalidExtension + oid}
		}
		return []string{issueRejected}
	}
	return []string{known.code}
}

// refusedKeyCode is the code of a key that crypto/ecdsa or crypto/mldsa
// refused. A compressed point is 02 or 03 and one coordinate (SEC 1 section
// 2.3.3); every other refused point is invalid.
func (k spkiInfo) refusedKeyCode() string {
	if k.oid != oidECPublicKey {
		return issueInvalidPublicKey
	}
	if body := k.keyBody; len(body) == 1+(k.bits+7)/8 && (body[0] == 2 || body[0] == 3) {
		return issueECCompressed
	}
	return issueECInvalidPoint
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

// damagedExtension finds the extension whose content crypto/x509 refuses: the
// first one it refuses in a certificate that is otherwise valid. crypto/x509
// reads the extensions in order, so this is the one its message is about, and
// neither the message nor the rest of the certificate matters.
func (c *lenientCert) damagedExtension() (string, bool) {
	for _, extension := range c.extensions[:min(len(c.extensions), maxExtensionSearch)] {
		if !strictAcceptsExtension(extension.full) {
			return extension.oid, true
		}
	}
	return "", false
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
				if keyIssue := publicKeyIssue(parseSPKI(cert.RawSubjectPublicKeyInfo)); keyIssue != "" {
					entry.issues = []string{keyIssue}
				}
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
	keyIssue := publicKeyIssue(lenient.key)
	insecure := keyIssue == issueLowOrderKey || keyIssue == issueZeroKey
	if parseErr == nil {
		entry.cert = cert
	} else if insecure {
		entry.issues = classifyRefusal(lenient, parseErr, "")
	} else {
		entry.issues = classifyRefusal(lenient, parseErr, keyIssue)
	}
	// Whoever accepts the certificate despite the refusal still gets a key
	// that protects nothing, so the refusal does not hide it.
	if keyIssue != "" && (parseErr == nil || insecure) {
		entry.issues = append(entry.issues, keyIssue)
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

// spkiSHA256 is the digest of the SubjectPublicKeyInfo of the certificate,
// empty when the entry cannot be read.
func (e certEntry) spkiSHA256() string {
	switch {
	case e.cert != nil:
		return sha256SumHex(e.cert.RawSubjectPublicKeyInfo)
	case e.lenient != nil:
		return sha256SumHex(e.lenient.spki)
	}
	return ""
}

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
	material.ParseIssues = unionSorted(material.ParseIssues, e.issues)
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
