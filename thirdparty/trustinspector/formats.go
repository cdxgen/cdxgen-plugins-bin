package main

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// Byte-level format detection and parsing for certificates and related
// trust material. Formats are detected by content, never by extension.

// pemScanLimit bounds how many PEM blocks are read from one file. It stops
// hostile or corrupt files from producing unbounded work.
const pemScanLimit = 2000

// sniffedMaterial is the parsed content of one file, before locations and
// deduplication are applied.
type sniffedMaterial struct {
	// certificates holds every certificate entry of the file in file order,
	// parsed, lenient or unreadable (see certEntry).
	certificates []certEntry
	privateKeys  []privateKeyMaterial
	keystores    []keystoreMaterial
	// notes are warnings about the file, already naming it.
	notes []string
}

type privateKeyMaterial struct {
	format string // RSA, EC, DSA, PKCS8, ENCRYPTED-PKCS8, ENCRYPTED-RSA, ..., OPENSSH
	facts  keyFacts
}

type keystoreMaterial struct {
	format string // JKS, JCEKS, PKCS12
	// complete is false when some or all of the store could not be read;
	// certs holds what was read.
	complete bool
	certs    []certEntry
	// privateKeyEntries counts the private-key entries; the keys themselves
	// are never read.
	privateKeyEntries int
	// secretKeyEntries counts the secret-key entries (a PKCS#12 reader only:
	// a JCEKS secret-key entry stops the walk before it can be counted).
	// secretKeyAlgorithm and secretKeySize describe them when every readable
	// one carries the same algorithm.
	secretKeyEntries   int
	secretKeyAlgorithm string
	secretKeySize      int
	// keyPairings pairs private-key entries with their certificates (see
	// keystoreKeyPair).
	keyPairings []keystoreKeyPair
}

// keystoreKeyPair is one private-key entry of a keystore and its certificate.
// In PKCS#12 the certificate is the one that carries the same localKeyId
// attribute (RFC 2985 pkcs-9-at-localKeyID) and alias is the bag's
// friendlyName; in JKS and JCEKS it is the first certificate of the entry's
// chain and alias is the entry's alias. certSha256 is that certificate's entry
// digest, absent when there is none.
type keystoreKeyPair struct {
	LocalKeyID string `json:"localKeyId,omitempty"`
	Alias      string `json:"alias,omitempty"`
	CertSHA256 string `json:"certSha256,omitempty"`
}

// errNotTrustMaterial marks input that is not parseable as any known format;
// callers treat it as "nothing found", never as a fatal error.
var errNotTrustMaterial = errors.New("not recognized trust material")

// sniffTrustMaterial classifies file content by inspecting its bytes. Binary
// containers come first (the JKS/JCEKS magic, the PKCS#12 PFX structure, DER
// certificates and PKCS#7): their payload can carry PEM text (an alias, a
// certificate extension) that must not shadow the real entries. PEM blocks
// (CERTIFICATE, TRUSTED CERTIFICATE, PKCS7, private keys) are read only from
// content that is none of those. OpenPGP armor is left to the OpenPGP reader.
// label names the file in the notes about it.
func sniffTrustMaterial(data []byte, label string) (*sniffedMaterial, error) {
	result := &sniffedMaterial{}
	if format, ok := javaKeystoreMagic(data); ok {
		store := readJavaTrustStore(data)
		result.keystores = append(result.keystores, keystoreMaterial{format: format, complete: store.complete, certs: store.certs, privateKeyEntries: store.privateKeys, keyPairings: store.keyPairings})
		if store.stoppedEarly {
			result.notes = append(result.notes, fmt.Sprintf("%s keystore %s: the walk stopped early", format, label))
		}
		result.noteUnreadable(label, store.certs)
		return result, nil
	}
	if cost, ok := pkcs12Iterations(data); ok {
		store := readPKCS12Store(data, cost)
		result.keystores = append(result.keystores, keystoreMaterial{
			format:             "PKCS12",
			complete:           store.complete,
			certs:              store.certs,
			privateKeyEntries:  store.privateKeys,
			secretKeyEntries:   store.secretKeys,
			secretKeyAlgorithm: store.secretKeyAlgorithm,
			secretKeySize:      store.secretKeySize,
			keyPairings:        store.keyPairings,
		})
		switch {
		case errors.Is(store.err, errPKCS12TooCostly):
			result.notes = append(result.notes, fmt.Sprintf("PKCS#12 file %s is over the iteration limit or budget and was not opened", label))
		case errors.Is(store.err, errPKCS12Unreadable):
			result.notes = append(result.notes, fmt.Sprintf("PKCS#12 file %s could not be read", label))
		case errors.Is(store.err, errPKCS12TooManySafes):
			result.notes = append(result.notes, fmt.Sprintf("PKCS#12 file %s has more than %d safes", label, maxPKCS12Safes))
		case errors.Is(store.err, errPKCS12Password):
			result.notes = append(result.notes, fmt.Sprintf("PKCS#12 file %s: no default or configured password opens it", label))
		}
		result.noteUnreadable(label, store.certs)
		return result, nil
	}
	// A damaged header of a file named as a keystore, and a PFX that
	// encoding/asn1 cannot read (BER lengths, another version), are stores
	// that could not be read.
	if format, ok := javaKeystorePrefix(data); ok && isJavaKeystoreName(strings.ToLower(baseName(label))) {
		result.keystores = append(result.keystores, keystoreMaterial{format: format})
		result.notes = append(result.notes, fmt.Sprintf("%s keystore %s: the walk stopped early", format, label))
		return result, nil
	}
	if content, ok := headerContent(data, 0x30); ok && looksLikePFX(content) {
		result.keystores = append(result.keystores, keystoreMaterial{format: "PKCS12"})
		result.notes = append(result.notes, fmt.Sprintf("PKCS#12 file %s could not be read", label))
		return result, nil
	}
	if entries := parseDERCertificates(data); len(entries) > 0 {
		result.certificates = append(result.certificates, entries...)
		result.noteUnreadable(label, entries)
		return result, nil
	}
	if entries, ok := parsePKCS7Entries(data); ok && len(entries) > 0 {
		result.certificates = append(result.certificates, entries...)
		result.noteUnreadable(label, entries)
		return result, nil
	}
	if key, ok := binaryPrivateKey(data); ok {
		result.privateKeys = append(result.privateKeys, key)
		return result, nil
	}
	if looksLikeP11Kit(data) {
		entries, limited := parseP11Kit(data)
		if limited {
			result.notes = append(result.notes, fmt.Sprintf("p11-kit object limit (%d) reached in %s", maxP11KitObjects, label))
		}
		result.noteUnreadable(label, entries)
		result.certificates = entries
		return result, nil
	}
	if parsePEMBlocks(data, result) {
		result.notes = append(result.notes, fmt.Sprintf("PEM block limit (%d) reached in %s", pemScanLimit, label))
	}
	result.noteUnreadable(label, result.certificates)
	if len(result.certificates) == 0 && len(result.privateKeys) == 0 {
		return nil, errNotTrustMaterial
	}
	return result, nil
}

// noteUnreadable adds one note for each entry that could not be read at all,
// naming the file and the entry's position. Lenient certificates get no note:
// they are in the report as materials.
func (s *sniffedMaterial) noteUnreadable(label string, entries []certEntry) {
	for index, entry := range entries {
		if entry.unreadable {
			s.notes = append(s.notes, fmt.Sprintf("certificate %d of %s could not be read", index+1, label))
		}
	}
}

// parseDERCertificates reads the certificates of a DER file: every top-level
// element is walked on its own, so one bad element does not hide the others,
// and a certificate revocation list is passed over.
// The file has to start with something shaped like a certificate (a DER
// private key, a CSR or a PKCS#7 is not claimed). Bytes after the last
// element that do not start a SEQUENCE (a trailing newline, say) are
// ignored, as OpenSSL's DER reader ignores them.
func parseDERCertificates(data []byte) []certEntry {
	if len(data) == 0 || data[0] != 0x30 {
		return nil
	}
	var entries []certEntry
	remaining := data
	for len(remaining) > 0 && remaining[0] == 0x30 && len(entries) < pemScanLimit {
		element, rest, err := readTLV(remaining)
		if looksLikeRevocationList(remaining) {
			if err != nil {
				break
			}
			remaining = rest
			continue
		}
		if err != nil {
			// A truncated element: an entry only when it begins like a
			// certificate.
			if looksLikeCertificatePrefix(remaining) {
				entries = append(entries, unreadableEntry(remaining))
			}
			break
		}
		entry, _ := newCertEntry(element.full, element.full, false)
		if entry.unreadable && !looksLikeCertificatePrefix(element.full) {
			break
		}
		entries = append(entries, entry)
		remaining = rest
	}
	return entries
}

// looksLikeCertificatePrefix reports whether data begins like a Certificate:
// SEQUENCE { SEQUENCE { [0] version or INTEGER serial, SEQUENCE { OID ...
// That is enough to tell a damaged certificate from a private key, a CSR, a
// certificate revocation list or any other SEQUENCE, and it reads only element
// headers.
func looksLikeCertificatePrefix(data []byte) bool {
	content, ok := headerContent(data, 0x30)
	if !ok || looksLikeRevocationList(data) {
		return false
	}
	tbs, ok := headerContent(content, 0x30)
	if !ok {
		return false
	}
	if len(tbs) > 0 && tbs[0] == 0xa0 {
		_, rest, err := readTLV(tbs)
		if err != nil {
			return false
		}
		tbs = rest
	}
	if len(tbs) < 2 || tbs[0] != 0x02 {
		return false
	}
	serial, rest, err := readTLV(tbs)
	if err != nil || len(serial.content) == 0 {
		return false
	}
	algorithm, ok := headerContent(rest, 0x30)
	return ok && len(algorithm) > 0 && algorithm[0] == 0x06
}

// headerContent returns the bytes after the header of the element at the
// start of data when its identifier is id, without requiring the element to
// be complete.
func headerContent(data []byte, id byte) ([]byte, bool) {
	if len(data) < 2 || data[0] != id {
		return nil, false
	}
	first := data[1]
	switch {
	case first < 0x80:
		return data[2:], true
	case first == 0x80:
		return data[2:], true
	case first == 0xff:
		return nil, false
	}
	count := int(first & 0x7f)
	if count > 4 || 2+count > len(data) {
		return nil, false
	}
	return data[2+count:], true
}

// pemBlock is one "-----BEGIN <type>-----" ... "-----END <type>-----" block:
// its type and its text from the BEGIN marker through the END marker.
type pemBlock struct {
	typ  string
	text []byte
}

// endMarkerIndex finds every "-----END <label>-----" marker in data in one
// pass and groups their positions by label. The label of a marker is what lies
// between "-----END " and the next "-----", at most 64 bytes, so only a window
// of that size is read after each marker.
func endMarkerIndex(data []byte) map[string][]int {
	marker := []byte("-----END ")
	dashes := []byte("-----")
	index := map[string][]int{}
	position := 0
	for {
		found := bytes.Index(data[position:], marker)
		if found < 0 {
			return index
		}
		position += found
		labelStart := position + len(marker)
		window := data[labelStart:min(len(data), labelStart+70)]
		if close := bytes.Index(window, dashes); close > 0 && close <= 64 && !bytes.ContainsAny(window[:close], "\r\n") {
			label := string(window[:close])
			index[label] = append(index[label], position)
		}
		position++
	}
}

// eachPEMBlock finds PEM blocks anywhere in data (embedded in a binary, or
// with no newline after the END marker, both of which Go's crypto/x509
// accepts in AppendCertsFromPEM's input once isolated) and calls fn for each,
// at most pemScanLimit. A BEGIN marker with no matching END is skipped and
// the scan goes on after it, so a broken block cannot hide the ones after it.
// The END markers are indexed once and read with one cursor per label, so the
// scan is linear however many BEGIN markers the data holds. Nothing is
// decoded here. It reports whether the scan stopped at pemScanLimit with more
// BEGIN markers left.
func eachPEMBlock(data []byte, fn func(pemBlock)) (limited bool) {
	begin := []byte("-----BEGIN ")
	dashes := []byte("-----")
	var endIndex map[string][]int
	cursors := map[string]int{}
	offset := 0
	for count := 0; count < pemScanLimit && offset < len(data); count++ {
		index := bytes.Index(data[offset:], begin)
		if index < 0 {
			return false
		}
		start := offset + index
		typeStart := start + len(begin)
		offset = typeStart
		typeLen := bytes.Index(data[typeStart:], dashes)
		if typeLen <= 0 || typeLen > 64 || bytes.ContainsAny(data[typeStart:typeStart+typeLen], "\r\n") {
			continue
		}
		typ := string(data[typeStart : typeStart+typeLen])
		bodyStart := typeStart + typeLen
		if endIndex == nil {
			endIndex = endMarkerIndex(data)
		}
		positions := endIndex[typ]
		// Positions of one label are sorted and bodyStart only grows, so the
		// cursor only moves forward.
		cursor := cursors[typ]
		for cursor < len(positions) && positions[cursor] < bodyStart {
			cursor++
		}
		cursors[typ] = cursor
		if cursor >= len(positions) {
			continue
		}
		endMarker := "-----END " + typ + "-----"
		endPosition := positions[cursor]
		// Another BEGIN before this block's END means this one is broken;
		// the scan resumes at that BEGIN rather than swallowing its block.
		if next := bytes.Index(data[bodyStart:endPosition], begin); next >= 0 {
			continue
		}
		end := endPosition + len(endMarker)
		fn(pemBlock{typ: typ, text: data[start:end]})
		offset = end
	}
	return offset < len(data) && bytes.Contains(data[offset:], begin)
}

// parsePEMBlocks dispatches PEM blocks on their type. Unrecognized blocks are
// skipped, matching report-1 behavior. A certificate block whose base64 is
// invalid, or whose bytes are not shaped like a certificate, is an entry that
// cannot be read: it is counted, and identified by the text of the block.
// A private key is named from its BEGIN line and RFC 1421 Proc-Type header;
// its body is decoded only to read the facts about its public side, and the
// block is then cleared in data (see privatekeys.go).
// It reports whether the block limit stopped the scan.
func parsePEMBlocks(data []byte, result *sniffedMaterial) (limited bool) {
	return eachPEMBlock(data, func(block pemBlock) {
		switch block.typ {
		// "X509 CERTIFICATE" is OpenSSL's legacy label (PEM_STRING_X509_OLD),
		// which it still reads as a certificate.
		case "CERTIFICATE", "X509 CERTIFICATE":
			result.certificates = append(result.certificates, pemCertificateEntry(block))
		case "TRUSTED CERTIFICATE":
			result.certificates = append(result.certificates, trustedCertificateEntry(block))
		case "PKCS7", "CMS":
			if body, ok := strictPEMBody(block.text); ok {
				if entries, ok := parsePKCS7Entries(body); ok {
					result.certificates = append(result.certificates, entries...)
				}
			}
		default:
			if format, ok := privateKeyPEMFormat(block); ok {
				result.privateKeys = append(result.privateKeys, pemPrivateKey(block, format))
			}
		}
	})
}

// pemCertificateEntry reads a CERTIFICATE block. Bytes after the Certificate
// inside the block are the issue "trailing-data".
func pemCertificateEntry(block pemBlock) certEntry {
	body, ok := strictPEMBody(block.text)
	if !ok {
		return unreadableEntry(block.text)
	}
	entry, _ := newCertEntry(body, block.text, true)
	return entry
}

// privateKeyPEMFormat classifies a private key from its BEGIN line, and marks
// legacy OpenSSL keys whose Proc-Type header says ENCRYPTED. The header
// cannot occur in the base64 body, whose alphabet has no ':' or ','.
func privateKeyPEMFormat(block pemBlock) (string, bool) {
	var format string
	switch block.typ {
	case "RSA PRIVATE KEY":
		format = "RSA"
	case "EC PRIVATE KEY":
		format = "EC"
	case "DSA PRIVATE KEY":
		format = "DSA"
	case "PRIVATE KEY":
		return "PKCS8", true
	case "ENCRYPTED PRIVATE KEY":
		return "ENCRYPTED-PKCS8", true
	case "OPENSSH PRIVATE KEY":
		return "OPENSSH", true
	default:
		return "", false
	}
	if bytes.Contains(block.text, []byte("Proc-Type: 4,ENCRYPTED")) {
		format = "ENCRYPTED-" + format
	}
	return format, true
}

// trustedCertificateEntry reads an OpenSSL "TRUSTED CERTIFICATE" block: the
// certificate DER followed by the appended X509_CERT_AUX, whose trust and
// reject lists are kept.
//
// The on-disk layout is the certificate DER followed by the aux DER: OpenSSL's
// i2d_X509_AUX/d2i_X509_AUX append or consume the aux structure after the
// plain certificate ("This data is appended to the X509 encoding when the
// *_X509_AUX routines are used"). The aux ASN.1 (OpenSSL 3.5,
// crypto/x509/x_x509a.c,
// https://github.com/openssl/openssl/blob/openssl-3.5/crypto/x509/x_x509a.c):
//
//	X509_CERT_AUX ::= SEQUENCE {
//	    trust  SEQUENCE OF OID        OPTIONAL,  -- trusted purposes
//	    reject [0] IMPLICIT SEQUENCE OF OID OPTIONAL,
//	    alias  UTF8String             OPTIONAL,
//	    keyid  OCTET STRING           OPTIONAL,
//	    other  [1] IMPLICIT SEQUENCE OF AlgorithmIdentifier OPTIONAL }
//
// A trust list matters as much as the reject list: OpenSSL then rejects every
// purpose not on it (obj_trust in crypto/x509/x509_trust.c), so a list that is
// present and empty accepts none. p11-kit writes a certificate that is neither
// trusted nor distrusted with such a list.
func trustedCertificateEntry(block pemBlock) certEntry {
	body, ok := strictPEMBody(block.text)
	if !ok {
		return unreadableEntry(block.text)
	}
	entry, aux := newCertEntry(body, block.text, false)
	if !entry.unreadable {
		var trustListed bool
		entry.trustAcceptedPurposes, entry.trustRejectedPurposes, trustListed = parseCertificateAux(aux)
		switch {
		case rejectsEveryPurpose(entry.trustAcceptedPurposes, entry.trustRejectedPurposes):
			entry.trust = trustDistrusted
		case trustListed && len(entry.trustAcceptedPurposes) == 0:
			entry.trust = trustNeither
		}
	}
	return entry
}

// parseCertificateAux reads the trust and reject OID lists out of an
// X509_CERT_AUX. It walks the elements one by one instead of unmarshalling
// the whole structure, so a field this reader does not need (an alias that
// is not valid UTF-8, an OID arc wider than 64 bits) cannot hide the lists,
// which OpenSSL still honors in that case. trustListed reports that there is a
// trust list, even an empty one. Recognized id-kp OIDs use the same
// short names as extKeyUsage (RFC 5280 section 4.2.1.12); others stay dotted.
func parseCertificateAux(aux []byte) (accepted, rejected []string, trustListed bool) {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(aux, &outer); err != nil || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, nil, false
	}
	remaining := outer.Bytes
	for len(remaining) > 0 {
		var element asn1.RawValue
		var err error
		if remaining, err = asn1.Unmarshal(remaining, &element); err != nil {
			break
		}
		switch {
		case element.Class == asn1.ClassUniversal && element.Tag == asn1.TagSequence && element.IsCompound:
			trustListed = true
			accepted = append(accepted, purposeNames(element.Bytes)...)
		case element.Class == asn1.ClassContextSpecific && element.Tag == 0 && element.IsCompound:
			rejected = append(rejected, purposeNames(element.Bytes)...)
		}
	}
	return uniqueSortedStrings(accepted), uniqueSortedStrings(rejected), trustListed
}

// purposeNames reads a sequence of OBJECT IDENTIFIER elements into purpose
// names.
func purposeNames(content []byte) []string {
	var names []string
	for count := 0; len(content) > 0 && count < pemScanLimit; count++ {
		var element asn1.RawValue
		var err error
		if content, err = asn1.Unmarshal(content, &element); err != nil {
			break
		}
		if element.Class != asn1.ClassUniversal || element.Tag != asn1.TagOID {
			continue
		}
		if oid, ok := dottedOID(element.Bytes); ok {
			names = append(names, extKeyUsageOIDName(oid))
		}
	}
	return names
}

// maxOIDBytes bounds the content of an OBJECT IDENTIFIER the readers decode,
// the same bound cdxgen's reader uses (MAX_OID_BYTES). Longer identifiers are
// treated as having no OID, so decoding stays linear in the input.
const maxOIDBytes = 64

// dottedOID renders the content octets of an OBJECT IDENTIFIER (X.690
// section 8.19) in dotted form. ok is false for empty or over-long content,
// and for a truncated final arc. Arcs are built in a uint64 and a big.Int is
// used only for an arc that overflows it, which the length bound keeps small.
func dottedOID(content []byte) (string, bool) {
	if len(content) == 0 || len(content) > maxOIDBytes || content[len(content)-1]&0x80 != 0 {
		return "", false
	}
	var arcs []string
	var small uint64
	var large *big.Int
	for _, b := range content {
		if large == nil && small>>57 != 0 {
			large = new(big.Int).SetUint64(small)
		}
		if large != nil {
			large.Lsh(large, 7)
			large.Or(large, big.NewInt(int64(b&0x7f)))
		} else {
			small = small<<7 | uint64(b&0x7f)
		}
		if b&0x80 != 0 {
			continue
		}
		if large != nil {
			arcs = append(arcs, large.String())
			large = nil
		} else {
			arcs = append(arcs, strconv.FormatUint(small, 10))
		}
		small = 0
	}
	// The first subidentifier packs the first two arcs (X.690 8.19.4).
	first, ok := new(big.Int).SetString(arcs[0], 10)
	if !ok {
		return "", false
	}
	parts := make([]string, 0, len(arcs)+1)
	switch {
	case first.Cmp(big.NewInt(40)) < 0:
		parts = append(parts, "0", first.String())
	case first.Cmp(big.NewInt(80)) < 0:
		parts = append(parts, "1", new(big.Int).Sub(first, big.NewInt(40)).String())
	default:
		parts = append(parts, "2", new(big.Int).Sub(first, big.NewInt(80)).String())
	}
	parts = append(parts, arcs[1:]...)
	return strings.Join(parts, "."), true
}

// extKeyUsageOIDName names a purpose OID through the extKeyUsageTable the
// strict reader also uses (certs.go); an OID the table does not carry stays
// dotted.
func extKeyUsageOIDName(oid string) string {
	for _, row := range extKeyUsageTable {
		if row.oid == oid {
			return row.name
		}
	}
	return oid
}

// parsePKCS7Entries reads the certificate set of a PKCS#7 SignedData content
// (RFC 5652 section 5.1): only the optional [0] certificates field, with every
// element on its own, so one that is not a certificate does not hide the
// others. Signatures are not verified. The walk accepts BER lengths, which
// real .p7b files commonly use. ok is false when the data is not a SignedData.
func parsePKCS7Entries(der []byte) (entries []certEntry, ok bool) {
	contentInfo, _, err := readTLV(der)
	if err != nil {
		return nil, false
	}
	parts, isSequence := sequenceChildren(contentInfo)
	// id-signedData (RFC 5652 section 5.1)
	if !isSequence || len(parts) < 2 || !parts[0].universal(tagOID) || !parts[1].is(classContext, 0) || !parts[1].constructed {
		return nil, false
	}
	if oid, _ := dottedOID(parts[0].content); oid != "1.2.840.113549.1.7.2" {
		return nil, false
	}
	wrapper, err := parts[1].children()
	if err != nil || len(wrapper) != 1 {
		return nil, false
	}
	signedData, isSequence := sequenceChildren(wrapper[0])
	if !isSequence || len(signedData) < 4 {
		return nil, false
	}
	// SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
	// certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL,
	// signerInfos }.
	for _, field := range signedData[3:] {
		if !field.is(classContext, 0) || !field.constructed {
			continue
		}
		elements, err := field.children()
		if err != nil {
			return nil, true
		}
		for _, element := range elements {
			if len(entries) >= pemScanLimit {
				break
			}
			// A certificate choice is a SEQUENCE; the other choices
			// (attribute certificates, other formats) carry context tags.
			if !element.universal(tagSequence) {
				continue
			}
			entry, _ := newCertEntry(element.full, element.full, true)
			entries = append(entries, entry)
		}
	}
	return entries, true
}

// embeddedCertificateBlocks extracts PEM CERTIFICATE blocks from binary
// content (go:embed pools, packaged resources). A Go string constant puts the
// END marker straight against other bytes, which is why eachPEMBlock isolates
// each block before decoding it. Only certificates that can be read are
// returned: a binary can hold the BEGIN line as plain text, which is not a
// certificate entry. DER-embedded certificates are out of scope (PLAN section
// 4.1). limited reports that the block limit stopped the scan.
func embeddedCertificateBlocks(data []byte) (entries []certEntry, limited bool) {
	limited = eachPEMBlock(data, func(block pemBlock) {
		if block.typ != "CERTIFICATE" {
			return
		}
		if entry := pemCertificateEntry(block); !entry.unreadable {
			entries = append(entries, entry)
		}
	})
	return entries, limited
}
