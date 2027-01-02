package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// Certificate identity for trustinspector/report-2. Every field is additive;
// the report-1 keys (fingerprint, serial, sha1/sha256, ...) keep their
// meaning, so a report-1 consumer keeps parsing unchanged.

// dnsNamesLimit caps the reported dnsNames list; dnsNamesTruncated marks a
// capped list.
const dnsNamesLimit = 20

// issuerLinkLimit bounds the O(n^2) issuer verification pass. Past it, issuer
// linking is skipped and an envelope warning is emitted. It is a variable so
// tests can tighten it; production keeps 5000.
var issuerLinkLimit = 5000

// Post-quantum algorithms are named from the shared table in pqtable.go,
// vendored from cdxgen's data/crypto-pq-algorithms.json: ML-DSA (FIPS 204,
// RFC 9881), SLH-DSA (FIPS 205, RFC 9909) and ML-KEM (FIPS 203, RFC 9935).
// Keys and signatures are named from these OIDs, not from crypto/x509, which
// (as of Go 1.27) knows ML-DSA but neither SLH-DSA nor ML-KEM. PLAN section
// 2.5 is the contract; cdxgen and safer-exec use the same names.

// nameConstraintsOID is the RFC 5280 section 4.2.1.10 extension. Go does not
// expose a "hasNameConstraints" bit, so presence of the extension is checked
// in the parsed extension list.
var nameConstraintsOID = asn1.ObjectIdentifier{2, 5, 29, 30}

// certLocation records where one certificate (or other material) was found.
// Report-1 kept only the first location; report-2 keeps every location.
type certLocation struct {
	path          string
	sourceType    string
	trustDomain   string
	fileExtension string
	sha1Value     string
	sha256Value   string
	// hostStore labels the host trust store this location came from (host
	// mode only), so a certificate found in several stores carries them all.
	hostStore string
}

// materialAccumulator deduplicates materials by identity
// (certSha256 || fingerprint || sha256 || path) and accumulates every
// location per identity, so no occurrence is lost.
type materialAccumulator struct {
	order     []string
	materials map[string]*trustMaterial
	locations map[string][]certLocation
	// certs keeps what issuer linking needs of each certificate, per
	// certSha256.
	certs map[string]*certNode
}

func newMaterialAccumulator() *materialAccumulator {
	return &materialAccumulator{
		materials: map[string]*trustMaterial{},
		locations: map[string][]certLocation{},
		certs:     map[string]*certNode{},
	}
}

func materialDedupKey(material *trustMaterial) string {
	return material.Kind + "\x00" + firstNonEmpty(materialIdentity(*material), material.Path)
}

func (a *materialAccumulator) add(material *trustMaterial, location certLocation) {
	key := materialDedupKey(material)
	if existing, ok := a.materials[key]; !ok {
		copied := *material
		a.materials[key] = &copied
		a.order = append(a.order, key)
	} else {
		// These are the sorted union over every occurrence. A parse issue such
		// as trailing-data belongs to the file's block, and the trust purposes
		// to a file whose format has them, so neither may depend on which file
		// was read first.
		mergeSorted(&existing.ParseIssues, material.ParseIssues)
		mergePurposes(&existing.TrustAcceptedPurposes, material.TrustAcceptedPurposes)
		mergePurposes(&existing.TrustRejectedPurposes, material.TrustRejectedPurposes)
	}
	if material.Kind == "certificate" && material.CertSHA256 != "" && material.node != nil {
		if _, ok := a.certs[material.CertSHA256]; !ok {
			a.certs[material.CertSHA256] = material.node
		}
	}
	a.locations[key] = append(a.locations[key], location)
}

// locationRank orders the locations of one material by what they say about
// the trust in it. A place that distrusts a certificate comes first, because
// the trust stores of a system honour it over any place that trusts the same
// certificate. A CA store comes next, where a p11-kit file, the source a store
// is made from, stands behind the store itself. Then come a package keyring,
// any other file, and last a binary that embeds the certificate.
func locationRank(location certLocation) int {
	switch {
	case location.sourceType == "embedded-binary":
		return 5
	case location.sourceType == "ca-blocklist":
		return 0
	case location.trustDomain == domainCAStore && !strings.HasSuffix(location.path, p11KitSuffix):
		return 1
	case location.trustDomain == domainCAStore:
		return 2
	case location.trustDomain != "" && location.trustDomain != "generic":
		return 3
	}
	return 4
}

// resolve merges the accumulated locations into one material per identity.
// path becomes the smallest path of the location that says most about the
// trust in the material (see locationRank), and sourceType, sha1/sha256,
// trustDomain and fileExtension follow that path, which keeps the report-1
// meaning of those fields ("sha1/sha256 are the file digests of path").
func (a *materialAccumulator) resolve() []trustMaterial {
	results := make([]trustMaterial, 0, len(a.order))
	for _, key := range a.order {
		material := a.materials[key]
		locations := a.locations[key]
		sort.SliceStable(locations, func(i, j int) bool {
			if ri, rj := locationRank(locations[i]), locationRank(locations[j]); ri != rj {
				return ri < rj
			}
			return locations[i].path < locations[j].path
		})
		var paths []string
		var sourceTypes []string
		var hostStores []string
		seenPath := map[string]bool{}
		seenSource := map[string]bool{}
		seenStore := map[string]bool{}
		for _, location := range locations {
			if !seenPath[location.path] {
				seenPath[location.path] = true
				paths = append(paths, location.path)
			}
			if location.sourceType != "" && !seenSource[location.sourceType] {
				seenSource[location.sourceType] = true
				sourceTypes = append(sourceTypes, location.sourceType)
			}
			if location.hostStore != "" && !seenStore[location.hostStore] {
				seenStore[location.hostStore] = true
				hostStores = append(hostStores, location.hostStore)
			}
		}
		sort.Strings(paths)
		sort.Strings(sourceTypes)
		sort.Strings(hostStores)
		first := locations[0]
		material.Path = first.path
		material.Paths = paths
		material.SourceType = first.sourceType
		material.SourceTypes = sourceTypes
		material.HostStores = hostStores
		material.SHA1 = first.sha1Value
		material.SHA256 = first.sha256Value
		material.TrustDomain = first.trustDomain
		material.FileExtension = first.fileExtension
		if material.Kind == "certificate" && locationRank(first) == 0 {
			// Another store may accept the certificate for some purposes, but
			// what is distrusted is accepted for none.
			material.TrustAcceptedPurposes = nil
		}
		material.Properties = buildMaterialProperties(material, first)
		results = append(results, *material)
	}
	sort.Slice(results, func(i, j int) bool { return materialLess(results[i], results[j]) })
	return results
}

// buildMaterialProperties rebuilds the per-material property list from the
// material and its primary (smallest-path) location. The report-1 properties
// keep their names and values; nothing new is added here so the report-1
// consumer output is unchanged.
func buildMaterialProperties(material *trustMaterial, location certLocation) []property {
	var values []property
	switch material.Kind {
	case "certificate":
		values = []property{
			{Name: "cdx:crypto:sourceType", Value: location.sourceType},
			{Name: "cdx:crypto:trustDomain", Value: location.trustDomain},
			{Name: "cdx:crypto:fileExtension", Value: firstNonEmpty(location.fileExtension, "crt")},
		}
		// An entry that could not be read has no basic constraints to report.
		if material.IsCA != nil {
			values = append(values, property{Name: "cdx:crypto:isCA", Value: fmt.Sprintf("%t", *material.IsCA)})
		}
	case "public-key":
		values = []property{
			{Name: "cdx:crypto:sourceType", Value: location.sourceType},
			{Name: "cdx:crypto:trustDomain", Value: location.trustDomain},
			{Name: "cdx:crypto:fileExtension", Value: firstNonEmpty(location.fileExtension, "gpg")},
		}
	default:
		values = []property{
			{Name: "cdx:crypto:sourceType", Value: location.sourceType},
		}
		// A keystore's readability is a fact about the file, not the
		// location; keep it.
		for _, p := range material.Properties {
			if p.Name == "cdx:crypto:keystoreReadable" {
				values = append(values, p)
			}
		}
	}
	return uniqueProperties(values)
}

// materialIdentity names the asset a material describes: the digest of a
// certificate, the fingerprint of an OpenPGP key, the SubjectPublicKeyInfo
// digest of any other public key, and the file for the rest.
func materialIdentity(material trustMaterial) string {
	if material.Kind == "public-key" && material.Fingerprint == "" && material.SPKISHA256 != "" {
		return material.SPKISHA256
	}
	return firstNonEmpty(material.CertSHA256, material.Fingerprint, material.SHA256, material.dedupID)
}

// materialLess is the total order over materials:
// (kind, certSha256 || fingerprint || sha256, path). No map iteration order
// or unstable sort reaches the output.
func materialLess(a, b trustMaterial) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	ai, bi := materialIdentity(a), materialIdentity(b)
	if ai != bi {
		return ai < bi
	}
	return a.Path < b.Path
}

// buildCertificateFields fills the report-2 identity fields for one parsed
// certificate. Location fields (path, digests, sourceType) are added later by
// the accumulator.
func buildCertificateFields(cert *x509.Certificate) *trustMaterial {
	certSHA := sha256SumHex(cert.Raw)
	spkiSHA := sha256SumHex(cert.RawSubjectPublicKeyInfo)
	selfSigned, unverified := certificateSelfSigned(cert)
	key := parseSPKI(cert.RawSubjectPublicKeyInfo)
	keyName, keyBits, keyOID := key.name, key.bits, key.oid
	if keyName == "" {
		keyName, keyBits, keyOID = publicKeyID(cert)
	}
	isCA := cert.IsCA
	material := &trustMaterial{
		node:                   nodeOfCert(cert),
		Kind:                   "certificate",
		Name:                   cert.Subject.CommonName,
		Algorithm:              publicKeyType(cert.PublicKeyAlgorithm, keyName),
		KeyStrength:            certificateKeyStrength(cert),
		CreatedAt:              cert.NotBefore.UTC().Format(time.RFC3339),
		ExpiresAt:              cert.NotAfter.UTC().Format(time.RFC3339),
		Fingerprint:            strings.ToUpper(certSHA),
		Subject:                cert.Subject.String(),
		Issuer:                 cert.Issuer.String(),
		Serial:                 cert.SerialNumber.String(),
		SerialHex:              fmt.Sprintf("%x", cert.SerialNumber),
		Format:                 "X.509",
		CertSHA256:             certSHA,
		SPKISHA256:             spkiSHA,
		SPKISHA256Base64:       base64.StdEncoding.EncodeToString(sha256SumBytes(cert.RawSubjectPublicKeyInfo)),
		CertVersion:            cert.Version,
		IsCA:                   &isCA,
		SelfSigned:             &selfSigned,
		SelfSignedUnverified:   unverified,
		Role:                   certificateRole(cert, selfSigned),
		KeyName:                keyName,
		KeyBits:                keyBits,
		KeyAlgorithmOid:        keyOID,
		KeyParameterSet:        key.parameterSet,
		RSAPublicExponent:      key.rsaPublicExponent(),
		SubjectKeyId:           hex.EncodeToString(cert.SubjectKeyId),
		AuthorityKeyId:         hex.EncodeToString(cert.AuthorityKeyId),
		KeyUsage:               keyUsageNames(cert.KeyUsage),
		ExtKeyUsage:            extKeyUsageNames(cert),
		SignatureAlgorithm:     signatureAlgorithmName(cert),
		SignatureAlgorithmOid:  signatureAlgorithmOID(cert),
		DNSNames:               truncateStrings(cert.DNSNames, dnsNamesLimit),
		DNSNamesTruncated:      len(cert.DNSNames) > dnsNamesLimit,
		OCSPServers:            sortedCopy(cert.OCSPServer),
		IssuingCertificateURLs: sortedCopy(cert.IssuingCertificateURL),
		CRLDistributionPoints:  sortedCopy(cert.CRLDistributionPoints),
		PolicyOIDs:             policyOIDStrings(cert),
		HasNameConstraints:     certificateHasNameConstraints(cert),
	}
	if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
		pathLen := cert.MaxPathLen
		material.PathLen = &pathLen
	}
	// RFC 9881 section 8.3 forbids the HashML-DSA key forms in X.509
	// certificates. The certificate is still reported: the issue code states
	// the conformance fact and cdxgen carries it onto the component.
	if pqAlgorithmForbiddenInCertificates(keyOID) {
		material.ParseIssues = unionSorted(material.ParseIssues, []string{issueHashMLDSAKey})
	}
	return material
}

// setCertificateName applies the name fallback chain from PLAN section 2.1:
// subject CN, else the first subject RDN value, else the file basename.
func setCertificateName(material *trustMaterial, cert *x509.Certificate, relPath string) {
	if cn := cert.Subject.CommonName; cn != "" {
		material.Name = cn
		return
	}
	for _, rdn := range cert.Subject.Names {
		if value, ok := rdn.Value.(string); ok && strings.TrimSpace(value) != "" {
			material.Name = value
			return
		}
	}
	material.Name = baseName(relPath)
}

// certificateSelfSigned follows PLAN sections 2.3 and 2.5: subject equals
// issuer AND the self-signature verifies. CheckSignature is used, not
// CheckSignatureFrom, which also refuses SHA-1 signatures (most older roots
// in CA stores) and signers that are not CAs. When the signature cannot be
// checked (an algorithm Go does not implement, or MD5), a self-issued
// certificate (equal names, and an authority key identifier that is absent
// or equals the subject key identifier) counts as self-signed, unverified.
func certificateSelfSigned(cert *x509.Certificate) (selfSigned, unverified bool) {
	return nodeSelfSigned(nodeOfCert(cert))
}

// signatureUncheckable reports whether a signature check failed only because
// Go cannot check it, not because the signature is wrong. The routed
// post-quantum and SM2 verifiers answer through errPQUncheckable, which
// marks a signature the certificate states but the check cannot decide.
func signatureUncheckable(err error) bool {
	var insecure x509.InsecureAlgorithmError
	return errors.Is(err, x509.ErrUnsupportedAlgorithm) || errors.Is(err, errPQUncheckable) || errors.As(err, &insecure)
}

// keyIDsChain reports whether child's authority key identifier, when it has
// one, names parent's subject key identifier.
func keyIDsChain(child, parent *x509.Certificate) bool {
	return len(child.AuthorityKeyId) == 0 || bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId)
}

// publicKeyID names a certificate's public key from its SubjectPublicKeyInfo
// (see spki.go for the naming rules), with its size in bits (0 for
// post-quantum and unknown keys) and the dotted OID of the algorithm. A key no
// name is known for is named by that OID (PLAN section 2.5).
func publicKeyID(cert *x509.Certificate) (name string, bits int, oid string) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil {
		oid = spki.Algorithm.Algorithm.String()
	}
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm || oid == "" {
		return cert.PublicKeyAlgorithm.String(), 0, oid
	}
	return oid, 0, oid
}

// certificateRole: root (self-signed, and CA or v1), intermediate (CA, not
// self-signed), leaf (everything else).
func certificateRole(cert *x509.Certificate, selfSigned bool) string {
	switch {
	case selfSigned && (cert.IsCA || cert.Version == 1):
		return "root"
	case cert.IsCA:
		return "intermediate"
	default:
		return "leaf"
	}
}

// keyUsageNames maps the RFC 5280 section 4.2.1.3 KeyUsage bits to their
// short names, in bit order.
func keyUsageNames(ku x509.KeyUsage) []string {
	if ku == 0 {
		return nil
	}
	type bit struct {
		flag x509.KeyUsage
		name string
	}
	bits := []bit{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "keyCertSign"},
		{x509.KeyUsageCRLSign, "cRLSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	var names []string
	for _, b := range bits {
		if ku&b.flag != 0 {
			names = append(names, b.name)
		}
	}
	return names
}

// extKeyUsageTable is the one list of extended key usage purposes both the
// strict and the lenient readers take their names from: each row carries the
// purpose crypto/x509 parses, the dotted OID the toolchain's crypto/x509
// assigns that purpose (read from x509.go of go1.27.4 under
// $(go env GOROOT)/src/crypto/x509/, the oidExtKeyUsage* block) and the short
// name the report shows. extKeyUsageNames maps parsed purposes through it and
// extKeyUsageOIDName maps raw purpose OIDs through it, so both readers name
// one purpose the same way.
var extKeyUsageTable = []struct {
	purpose x509.ExtKeyUsage
	oid     string
	name    string
}{
	{x509.ExtKeyUsageAny, "2.5.29.37.0", "any"},
	{x509.ExtKeyUsageServerAuth, "1.3.6.1.5.5.7.3.1", "serverAuth"},
	{x509.ExtKeyUsageClientAuth, "1.3.6.1.5.5.7.3.2", "clientAuth"},
	{x509.ExtKeyUsageCodeSigning, "1.3.6.1.5.5.7.3.3", "codeSigning"},
	{x509.ExtKeyUsageEmailProtection, "1.3.6.1.5.5.7.3.4", "emailProtection"},
	{x509.ExtKeyUsageIPSECEndSystem, "1.3.6.1.5.5.7.3.5", "ipsecEndSystem"},
	{x509.ExtKeyUsageIPSECTunnel, "1.3.6.1.5.5.7.3.6", "ipsecTunnel"},
	{x509.ExtKeyUsageIPSECUser, "1.3.6.1.5.5.7.3.7", "ipsecUser"},
	{x509.ExtKeyUsageTimeStamping, "1.3.6.1.5.5.7.3.8", "timeStamping"},
	{x509.ExtKeyUsageOCSPSigning, "1.3.6.1.5.5.7.3.9", "ocspSigning"},
	{x509.ExtKeyUsageMicrosoftServerGatedCrypto, "1.3.6.1.4.1.311.10.3.3", "msSGC"},
	{x509.ExtKeyUsageNetscapeServerGatedCrypto, "2.16.840.1.113730.4.1", "nsSGC"},
	{x509.ExtKeyUsageMicrosoftCommercialCodeSigning, "1.3.6.1.4.1.311.2.1.22", "microsoftCommercialCodeSigning"},
	{x509.ExtKeyUsageMicrosoftKernelCodeSigning, "1.3.6.1.4.1.311.61.1.1", "microsoftKernelCodeSigning"},
}

// extKeyUsageNames uses the RFC 5280 section 4.2.1.12 short names of the
// extKeyUsageTable for the recognized purposes and dotted OIDs for
// x509.UnknownExtKeyUsage entries.
func extKeyUsageNames(cert *x509.Certificate) []string {
	var values []string
	for _, eku := range cert.ExtKeyUsage {
		for _, row := range extKeyUsageTable {
			if row.purpose == eku {
				values = append(values, row.name)
				break
			}
		}
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		values = append(values, oid.String())
	}
	return sortedCopy(values)
}

// signatureAlgorithmName is the post-quantum name for its OID (PLAN section
// 2.5), else the GM/T name, else Go's SignatureAlgorithm.String()
// ("SHA256-RSA"), else the dotted OID.
func signatureAlgorithmName(cert *x509.Certificate) string {
	oid := signatureAlgorithmOID(cert)
	if pq, ok := pqAlgorithmName(oid); ok {
		return pq
	}
	if name, ok := signatureAlgorithmNamesByOID[oid]; ok {
		return name
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm || oid == "" {
		return cert.SignatureAlgorithm.String()
	}
	return oid
}

// signatureAlgorithmNamesByOID names the signature algorithm OIDs no
// registry Go reads carries: the GM/T ones (GB/T 32918, GM/T 0006), whose
// spellings follow the cdxgen shared names.
var signatureAlgorithmNamesByOID = map[string]string{
	"1.2.156.10197.1.501": "SM2withSM3",
	"1.2.156.10197.1.504": "SM3withRSA",
}

// signatureAlgorithmOID is the dotted OID from the certificate's raw DER
// AlgorithmIdentifier. Go exposes the raw bytes but no OID field, so the OID
// is decoded here.
func signatureAlgorithmOID(cert *x509.Certificate) string {
	if len(cert.RawSignatureAlgorithm) == 0 {
		return ""
	}
	var algorithmIdentifier struct {
		Algorithm asn1.ObjectIdentifier
	}
	if _, err := asn1.Unmarshal(cert.RawSignatureAlgorithm, &algorithmIdentifier); err != nil {
		return ""
	}
	return algorithmIdentifier.Algorithm.String()
}

func policyOIDStrings(cert *x509.Certificate) []string {
	if len(cert.PolicyIdentifiers) == 0 {
		return nil
	}
	values := make([]string, 0, len(cert.PolicyIdentifiers))
	for _, oid := range cert.PolicyIdentifiers {
		values = append(values, oid.String())
	}
	return sortedCopy(values)
}

func certificateHasNameConstraints(cert *x509.Certificate) bool {
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(nameConstraintsOID) {
			return true
		}
	}
	return false
}

// linkIssuers adds, for each pair (child, parent) of certificates found in
// this run whose names chain (child issuer == parent subject), the parent's
// certSha256 to child.issuers when the child's signature verifies under the
// parent's key; a certificate never lists itself. CheckSignature is used,
// which allows SHA-1 and skips CA constraint checks: the edge means "signed
// by this key". A pair whose signature cannot be checked (PLAN section 2.5)
// goes to issuersUnverified instead, when the key identifiers agree. Only
// same-name pairs are verified; past issuerLinkLimit certificates the pass is
// skipped with a warning.
func linkIssuers(materials []trustMaterial, certs map[string]*certNode) []string {
	var indexes []int
	for index := range materials {
		if materials[index].CertSHA256 != "" && certs[materials[index].CertSHA256] != nil {
			indexes = append(indexes, index)
		}
	}
	if len(indexes) > issuerLinkLimit {
		return []string{fmt.Sprintf("issuer linking skipped: more than %d certificates found", issuerLinkLimit)}
	}
	bySubject := map[string][]int{}
	for _, index := range indexes {
		subject := string(certs[materials[index].CertSHA256].rawSubject)
		bySubject[subject] = append(bySubject[subject], index)
	}
	for _, childIndex := range indexes {
		child := certs[materials[childIndex].CertSHA256]
		var verified, unverified []string
		for _, parentIndex := range bySubject[string(child.rawIssuer)] {
			if parentIndex == childIndex {
				continue
			}
			parent := certs[materials[parentIndex].CertSHA256]
			// A lenient parent whose key cannot be built, or a signature
			// algorithm that cannot be checked, links by key identifier only.
			// The algorithm resolves from the child: it is the certificate
			// the signature was made over.
			switch err := parent.check(child.sigOID, child.sigAlgo, child.tbs, child.signature); {
			case err == nil:
				verified = append(verified, materials[parentIndex].CertSHA256)
			case parent.uncheckable(err) && nodeKeyIDsChain(child, parent):
				unverified = append(unverified, materials[parentIndex].CertSHA256)
			}
		}
		materials[childIndex].Issuers = sortedCopy(verified)
		materials[childIndex].IssuersUnverified = sortedCopy(unverified)
	}
	return nil
}

func sortedCopy(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	copied := make([]string, len(values))
	copy(copied, values)
	sort.Strings(copied)
	return copied
}

// truncateStrings caps a list and reports whether it was capped.
func truncateStrings(values []string, limit int) []string {
	if len(values) == 0 {
		return nil
	}
	if len(values) <= limit {
		return sortedCopy(values)
	}
	capped := make([]string, limit)
	copy(capped, values)
	sort.Strings(capped)
	return capped
}

// baseName is the file-name fallback for material names.
func baseName(path string) string {
	return filepath.Base(path)
}

// mergeSorted adds values to a sorted list.
func mergeSorted(list *[]string, values []string) {
	if len(values) > 0 {
		*list = unionSorted(*list, values)
	}
}

// maxTrustPurposes bounds the accepted and the rejected purposes of one
// material. Real trust lists have fewer than ten.
const maxTrustPurposes = 100

// mergePurposes is mergeSorted for the purposes of a trust list. It keeps one
// purpose more than the limit, so that limitPurposes can tell that some are
// missing. The first ones in the sort order stay, whatever order the lists come in.
func mergePurposes(list *[]string, values []string) {
	mergeSorted(list, values)
	if len(*list) > maxTrustPurposes {
		*list = (*list)[:maxTrustPurposes+1]
	}
}

// limitPurposes cuts the trust purposes of the materials to the limit and
// returns a warning for each material that had more.
func limitPurposes(materials []trustMaterial) []string {
	var warnings []string
	for i := range materials {
		material, cut := &materials[i], false
		for _, list := range []*[]string{&material.TrustAcceptedPurposes, &material.TrustRejectedPurposes} {
			if len(*list) > maxTrustPurposes {
				*list, cut = (*list)[:maxTrustPurposes], true
			}
		}
		if cut {
			warnings = append(warnings, fmt.Sprintf("trust purpose limit (%d) reached for a certificate in %s", maxTrustPurposes, material.Path))
		}
	}
	return warnings
}

// unionSorted returns the sorted union of two string lists.
func unionSorted(a, b []string) []string {
	merged := append(append([]string{}, a...), b...)
	sort.Strings(merged)
	return slices.Compact(merged)
}
