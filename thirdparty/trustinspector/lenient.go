package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// The lenient certificate reader. crypto/x509 refuses a certificate for one
// bad field (a curve it does not implement, a name string with an "@" in a
// PrintableString, an RSA exponent wider than an int), and a refused
// certificate used to disappear from the report. This file reads the
// structure of RFC 5280 section 4.1,
//
//	Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
//
// directly, so every certificate entry in a file still gives one material:
// parsed (crypto/x509 accepted it), lenient (it refused, the walk succeeded)
// or unreadable (not even the walk succeeds). Nothing here decodes a private
// key: the walk accepts a SEQUENCE only when it is shaped like a certificate.

// lenientCert is a certificate read by walking its structure.
type lenientCert struct {
	// raw is the outer Certificate element exactly as stored.
	raw []byte
	// ber reports a BER-only length form somewhere in the certificate.
	ber bool

	tbs       []byte
	sigAlg    []byte
	signature []byte
	sigFull   []byte
	sigAlgOID string

	version      int
	serial       *big.Int
	issuerRaw    []byte
	subjectRaw   []byte
	issuer       pkix.RDNSequence
	subject      pkix.RDNSequence
	issuerOK     bool
	subjectOK    bool
	notBefore    time.Time
	notAfter     time.Time
	hasNotBefore bool
	hasNotAfter  bool
	spki         []byte
	key          spkiInfo

	// tbsChildren, extensionsIndex and extensions keep the raw spans the
	// extension search and the extension readers need. extensionsIndex is
	// the position of the [3] element among tbsChildren, or -1.
	tbsChildren     []tlv
	extensionsIndex int
	extensions      []extensionEntry
	// sanRefused is set when crypto/x509 refused the SubjectAltName
	// extension itself; its names are then not reported.
	sanRefused bool
}

const sanOID = "2.5.29.17"

type extensionEntry struct {
	oid      string
	critical bool
	value    []byte // content of the extnValue OCTET STRING
	full     []byte // the whole Extension element
}

// isSequenceWith reports whether element is a SEQUENCE and returns its
// children.
func sequenceChildren(element tlv) ([]tlv, bool) {
	if !element.universal(tagSequence) || !element.constructed {
		return nil, false
	}
	children, err := element.children()
	return children, err == nil
}

// leadingChildren reads at most limit children of a SEQUENCE and leaves what
// follows them unread, as crypto/x509 does where it takes the fields it knows
// from the front of a SEQUENCE. ok is false when one of the children it reads
// is damaged.
func leadingChildren(element tlv, limit int) (children []tlv, ok bool) {
	if !element.universal(tagSequence) || !element.constructed {
		return nil, false
	}
	remaining := element.content
	for len(remaining) > 0 && len(children) < limit {
		child, rest, err := readTLV(remaining)
		if err != nil {
			return nil, false
		}
		children, remaining = append(children, child), rest
	}
	return children, true
}

// algorithmIdentifier reads an AlgorithmIdentifier's OID and parameters.
func algorithmIdentifier(element tlv) (oid string, parameters *tlv, ok bool) {
	children, ok := leadingChildren(element, 2)
	if !ok || len(children) == 0 || !children[0].universal(tagOID) {
		return "", nil, false
	}
	oid, ok = dottedOID(children[0].content)
	if !ok {
		return "", nil, false
	}
	if len(children) >= 2 {
		return oid, &children[1], true
	}
	return oid, nil, true
}

// walkCertificate reads one Certificate element from the start of data. rest
// is whatever follows the element. An error means the bytes do not start
// with something shaped like a certificate.
func walkCertificate(data []byte) (*lenientCert, []byte, error) {
	outer, rest, err := readTLV(data)
	if err != nil {
		return nil, nil, err
	}
	parts, ok := leadingChildren(outer, 3)
	if !ok || len(parts) < 3 || !parts[1].universal(tagSequence) || !parts[2].universal(tagBitString) || len(parts[2].content) < 1 {
		return nil, nil, errTLV
	}
	sigAlgOID, _, ok := algorithmIdentifier(parts[1])
	if !ok {
		return nil, nil, errTLV
	}
	cert := &lenientCert{
		raw:             outer.full,
		ber:             outer.containsBER(),
		tbs:             parts[0].full,
		sigAlg:          parts[1].full,
		signature:       parts[2].content[1:],
		sigFull:         parts[2].full,
		sigAlgOID:       sigAlgOID,
		extensionsIndex: -1,
	}
	if err := cert.walkTBS(parts[0]); err != nil {
		return nil, nil, err
	}
	return cert, rest, nil
}

// walkTBS checks the shape of TBSCertificate and reads the identity fields.
// The shape (serial, signature algorithm, issuer, validity, subject, SPKI)
// must hold; the content of those fields is read as far as it can be.
func (c *lenientCert) walkTBS(tbs tlv) error {
	children, ok := sequenceChildren(tbs)
	if !ok {
		return errTLV
	}
	c.tbsChildren = children
	index := 0
	c.version = 1
	if index < len(children) && children[index].is(classContext, 0) && children[index].constructed {
		inner, err := children[index].children()
		if err == nil && len(inner) == 1 && inner[0].universal(tagInteger) && len(inner[0].content) > 0 && len(inner[0].content) <= 4 {
			c.version = int(bigIntFromContent(inner[0].content).Int64()) + 1
		} else {
			c.version = 0
		}
		index++
	}
	if index+6 > len(children) {
		return errTLV
	}
	serial, signature, issuer, validity, subject, spki := children[index], children[index+1], children[index+2], children[index+3], children[index+4], children[index+5]
	if !serial.universal(tagInteger) || len(serial.content) == 0 {
		return errTLV
	}
	if _, _, ok := algorithmIdentifier(signature); !ok {
		return errTLV
	}
	if !issuer.universal(tagSequence) || !subject.universal(tagSequence) {
		return errTLV
	}
	times, ok := leadingChildren(validity, 2)
	if !ok || len(times) < 2 {
		return errTLV
	}
	spkiParts, ok := leadingChildren(spki, 2)
	if !ok || len(spkiParts) < 2 || !spkiParts[1].universal(tagBitString) {
		return errTLV
	}
	if _, _, ok := algorithmIdentifier(spkiParts[0]); !ok {
		return errTLV
	}
	// Go skips one optional issuerUniqueID [1] and one optional
	// subjectUniqueID [2], both primitive, reads the extensions from a [3]
	// that comes next, and ignores whatever follows.
	next := index + 6
	for _, tag := range []int{1, 2} {
		if next < len(children) && children[next].is(classContext, tag) && !children[next].constructed {
			next++
		}
	}
	if next < len(children) && children[next].is(classContext, 3) && children[next].constructed {
		c.extensionsIndex = next
	}
	c.serial = bigIntFromContent(serial.content)
	c.issuerRaw, c.subjectRaw = issuer.full, subject.full
	c.issuer, c.issuerOK = decodeName(issuer)
	c.subject, c.subjectOK = decodeName(subject)
	c.notBefore, c.hasNotBefore = parseCertTime(times[0])
	c.notAfter, c.hasNotAfter = parseCertTime(times[1])
	c.spki = spki.full
	c.key = parseSPKI(spki.full)
	c.readExtensions()
	return nil
}

// readExtensions reads the [3] extensions list into entries. When the list is
// damaged, the entries read before the damage are kept. Data after the list in
// [3], and after extnValue in an Extension, is ignored, as crypto/x509 ignores
// it.
func (c *lenientCert) readExtensions() {
	if c.extensionsIndex < 0 {
		return
	}
	first, _, err := readTLV(c.tbsChildren[c.extensionsIndex].content)
	if err != nil {
		return
	}
	list, ok := sequenceChildren(first)
	if !ok {
		return
	}
	for _, item := range list {
		parts, ok := leadingChildren(item, 2)
		if !ok || len(parts) < 2 || !parts[0].universal(tagOID) {
			return
		}
		oid, ok := dottedOID(parts[0].content)
		if !ok {
			return
		}
		entry := extensionEntry{oid: oid, full: item.full}
		value := parts[1]
		if value.universal(tagBoolean) {
			parts, ok = leadingChildren(item, 3)
			if !ok || len(parts) < 3 || len(value.content) != 1 {
				return
			}
			entry.critical = value.content[0] != 0
			value = parts[2]
		}
		if !value.universal(tagOctetString) {
			return
		}
		entry.value = value.content
		c.extensions = append(c.extensions, entry)
	}
}

func (c *lenientCert) extension(oid string) *extensionEntry {
	for index := range c.extensions {
		if c.extensions[index].oid == oid {
			return &c.extensions[index]
		}
	}
	return nil
}

// subjectKeyID reads the SubjectKeyIdentifier (RFC 5280 section 4.2.1.2).
func (c *lenientCert) subjectKeyID() []byte {
	if ext := c.extension("2.5.29.14"); ext != nil {
		if value, _, err := readTLV(ext.value); err == nil && value.universal(tagOctetString) {
			return value.content
		}
	}
	return nil
}

// authorityKeyID reads the keyIdentifier of the AuthorityKeyIdentifier
// (RFC 5280 section 4.2.1.1).
func (c *lenientCert) authorityKeyID() []byte {
	if ext := c.extension("2.5.29.35"); ext != nil {
		if sequence, _, err := readTLV(ext.value); err == nil {
			if children, ok := sequenceChildren(sequence); ok {
				for _, child := range children {
					if child.is(classContext, 0) && !child.constructed {
						return child.content
					}
				}
			}
		}
	}
	return nil
}

const (
	keyUsageOID    = "2.5.29.15"
	extKeyUsageOID = "2.5.29.37"
)

// keyUsageBitNames lists the RFC 5280 section 4.2.1.3 KeyUsage bits in bit
// order, the names and order keyUsageNames reports on the strict path.
var keyUsageBitNames = []string{
	"digitalSignature",
	"contentCommitment",
	"keyEncipherment",
	"dataEncipherment",
	"keyAgreement",
	"keyCertSign",
	"cRLSign",
	"encipherOnly",
	"decipherOnly",
}

// keyUsage reads the KeyUsage extension (RFC 5280 section 4.2.1.3): a BIT
// STRING whose named bits are read in RFC order. The leading content octet
// counts the unused bits of the last byte, so a bit at or past the declared
// count is padding, not a use. The first element of extnValue is read the
// way crypto/x509 reads it and whatever follows it is ignored. A constructed
// BIT STRING, and one whose padding bits of the last octet are set, name no
// use: crypto/x509 refuses the whole certificate for either ("invalid key
// usage", ReadASN1BitString of the toolchain's vendored cryptobyte).
func (c *lenientCert) keyUsage() []string {
	ext := c.extension(keyUsageOID)
	if ext == nil {
		return nil
	}
	bitString, _, err := readTLV(ext.value)
	if err != nil || bitString.constructed || !bitString.universal(tagBitString) {
		return nil
	}
	if len(bitString.content) < 1 || int(bitString.content[0]) > 7 {
		return nil
	}
	unused := int(bitString.content[0])
	bits := bitString.content[1:]
	if len(bits) > 0 && bits[len(bits)-1]&(0xff>>uint(8-unused)) != 0 {
		return nil
	}
	totalBits := len(bits)*8 - unused
	var values []string
	for index, name := range keyUsageBitNames {
		if index < totalBits && bits[index/8]&(0x80>>(index%8)) != 0 {
			values = append(values, name)
		}
	}
	return values
}

// extKeyUsage reads the ExtendedKeyUsage extension (RFC 5280 section
// 4.2.1.12): a SEQUENCE of purpose OIDs, named the way the strict path names
// them (extKeyUsageOIDName) and sorted as extKeyUsageNames sorts. The first
// element of extnValue is read the way crypto/x509 reads it and whatever
// follows it is ignored. A child that is not an OID, whose OID encoding is
// damaged, or that carries a constructed tag (crypto/x509 refuses the whole
// certificate for one, with "invalid extended key usages") is skipped on its
// own: the cdxgen JavaScript reader filters the purpose list on the OID tag
// the same way (lib/inventory/certificateParse.js), so one malformed child
// does not hide the purposes that did parse.
func (c *lenientCert) extKeyUsage() []string {
	ext := c.extension(extKeyUsageOID)
	if ext == nil {
		return nil
	}
	sequence, _, err := readTLV(ext.value)
	if err != nil || !sequence.universal(tagSequence) {
		return nil
	}
	children, ok := sequenceChildren(sequence)
	if !ok {
		return nil
	}
	var values []string
	for _, child := range children {
		if child.constructed || !child.universal(tagOID) {
			continue
		}
		oid, ok := dottedOID(child.content)
		if !ok {
			continue
		}
		values = append(values, extKeyUsageOIDName(oid))
	}
	return sortedCopy(values)
}

// basicConstraints reads BasicConstraints (RFC 5280 section 4.2.1.9). ok is
// false when the extension is absent or does not parse as that shape. The
// first element of extnValue is read the way crypto/x509 reads it
// (parseBasicConstraintsExtension in parser.go of the toolchain source) and
// whatever follows it is ignored: a leading BOOLEAN sets isCA, a following
// INTEGER sets pathLen, and the rest of the SEQUENCE is not read. A BOOLEAN
// whose content is not one octet of 0x00 or 0xff, and an INTEGER that is
// empty, not minimally encoded, negative, or past an int, refuse the
// extension the way crypto/x509 refuses the certificate (ReadASN1Boolean,
// checkASN1Integer and the unsigned integer read of the toolchain's vendored
// cryptobyte).
func (c *lenientCert) basicConstraints() (isCA bool, pathLen *int, ok bool) {
	ext := c.extension("2.5.29.19")
	if ext == nil {
		return false, nil, false
	}
	sequence, _, err := readTLV(ext.value)
	if err != nil || !sequence.universal(tagSequence) {
		return false, nil, false
	}
	children, isSequence := sequenceChildren(sequence)
	if !isSequence {
		return false, nil, false
	}
	index := 0
	if index < len(children) && children[index].universal(tagBoolean) {
		content := children[index].content
		if len(content) != 1 || content[0] != 0x00 && content[0] != 0xff {
			return false, nil, false
		}
		isCA = content[0] == 0xff
		index++
	}
	if index < len(children) && children[index].universal(tagInteger) {
		content := children[index].content
		if len(content) == 0 || len(content) >= 2 && (content[0] == 0x00 && content[1]&0x80 == 0 || content[0] == 0xff && content[1]&0x80 == 0x80) {
			return false, nil, false
		}
		value := bigIntFromContent(content)
		if value.Sign() < 0 || !value.IsInt64() || value.Int64() > math.MaxInt {
			return false, nil, false
		}
		pathLenValue := int(value.Int64())
		pathLen = &pathLenValue
	}
	return isCA, pathLen, true
}

// sanParses reports whether crypto/x509 accepts the SubjectAltName extension
// (RFC 5280 section 4.2.1.6). It asks the strict parser itself, with this
// extension put alone into a certificate that is otherwise valid, so the
// answer does not depend on which refusal the classifier reported first and
// follows Go's rules for names, URIs and addresses as they change.
func (c *lenientCert) sanParses() bool {
	ext := c.extension(sanOID)
	if ext == nil || c.sanRefused {
		return false
	}
	return strictAcceptsExtension(ext.full)
}

var (
	probeOnce  sync.Once
	probeParts *lenientCert
)

// strictAcceptsExtension parses a throwaway valid certificate whose
// extensions are exactly the given Extension element.
func strictAcceptsExtension(extension []byte) bool {
	probeOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "probe"},
			NotBefore:    time.Unix(1700000000, 0),
			NotAfter:     time.Unix(1900000000, 0),
			DNSNames:     []string{"probe.example"},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return
		}
		if walked, _, err := walkCertificate(der); err == nil && walked.extensionsIndex >= 0 {
			probeParts = walked
		}
	})
	if probeParts == nil {
		return false
	}
	var children [][]byte
	for index, child := range probeParts.tbsChildren {
		if index == probeParts.extensionsIndex {
			children = append(children, encodeDERElement(0xa3, encodeDERElement(0x30, extension)))
			continue
		}
		children = append(children, child.full)
	}
	probe := encodeDERElement(0x30, encodeDERElement(0x30, children...), probeParts.sigAlg, probeParts.sigFull)
	_, err := x509Parse(probe)
	return err == nil
}

// dnsNames reads the dNSName entries of SubjectAltName. Nothing is reported
// unless the strict parser accepts the extension (see sanParses), so the
// names of a damaged extension never reach the report, and every name listed
// is 7-bit IA5.
func (c *lenientCert) dnsNames() []string {
	if !c.sanParses() {
		return nil
	}
	sequence, _, err := readTLV(c.extension(sanOID).value)
	if err != nil {
		return nil
	}
	children, _ := sequenceChildren(sequence)
	var names []string
	for _, child := range children {
		if child.is(classContext, 2) && !child.constructed {
			names = append(names, string(child.content))
		}
	}
	return names
}

// dottedOID is in formats.go.

// decodeName reads a Name (RFC 5280 section 4.1.2.4) into an RDNSequence.
// An attribute whose type OID has an arc wider than an int is dropped.
// ok is false when the structure of the Name is damaged.
func decodeName(name tlv) (pkix.RDNSequence, bool) {
	sets, ok := sequenceChildren(name)
	if !ok {
		return nil, false
	}
	var sequence pkix.RDNSequence
	for _, set := range sets {
		if !set.universal(tagSet) || !set.constructed {
			return sequence, false
		}
		attributes, err := set.children()
		if err != nil {
			return sequence, false
		}
		var rdn pkix.RelativeDistinguishedNameSET
		for _, attribute := range attributes {
			parts, ok := sequenceChildren(attribute)
			if !ok || len(parts) != 2 || !parts[0].universal(tagOID) {
				return sequence, false
			}
			dotted, ok := dottedOID(parts[0].content)
			if !ok {
				return sequence, false
			}
			oid, ok := parseOIDString(dotted)
			if !ok {
				continue
			}
			rdn = append(rdn, pkix.AttributeTypeAndValue{Type: oid, Value: nameValue(parts[1])})
		}
		if len(rdn) > 0 {
			sequence = append(sequence, rdn)
		}
	}
	return sequence, true
}

func parseOIDString(dotted string) (asn1.ObjectIdentifier, bool) {
	parts := strings.Split(dotted, ".")
	oid := make(asn1.ObjectIdentifier, 0, len(parts))
	for _, part := range parts {
		arc, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		oid = append(oid, arc)
	}
	return oid, true
}

// nameValue decodes an attribute value the way crypto/x509 does, without
// refusing invalid content. The six string types Go turns into a string are
// read leniently: UTF8String, PrintableString, IA5String and NumericString as
// UTF-8 with invalid bytes replaced by U+FFFD (as a WHATWG TextDecoder does),
// TeletexString as Latin-1 and BMPString as UTF-16BE (a trailing U+0000
// terminator is dropped, as Go drops it; a dangling odd byte becomes U+FFFD).
// A value of any other type, VisibleString and UniversalString included, is
// kept raw, as readASN1Any keeps it: pkix prints it as "#" and the hex of its
// DER element, and a named attribute (CN, O ...) with such a value is not
// printed at all.
func nameValue(value tlv) any {
	raw := asn1.RawValue{FullBytes: value.full}
	if value.class != classUniversal {
		return raw
	}
	switch value.tag {
	case tagUTF8String, tagPrintableString, tagIA5String, tagNumericString:
		return decodeUTF8Lenient(value.content)
	case tagTeletexString:
		runes := make([]rune, len(value.content))
		for index, octet := range value.content {
			runes[index] = rune(octet)
		}
		return string(runes)
	case tagBMPString:
		content := value.content
		if len(content) >= 2 && len(content)%2 == 0 && content[len(content)-1] == 0 && content[len(content)-2] == 0 {
			content = content[:len(content)-2]
		}
		units := make([]uint16, 0, len(content)/2)
		for index := 0; index+1 < len(content); index += 2 {
			units = append(units, uint16(content[index])<<8|uint16(content[index+1]))
		}
		text := string(utf16.Decode(units))
		if len(content)%2 != 0 {
			text += "�"
		}
		return text
	}
	return raw
}

// decodeUTF8Lenient decodes UTF-8 the way the WHATWG Encoding standard does:
// each maximal invalid subpart becomes one U+FFFD. Go's own range loop
// replaces every byte of a truncated multi-byte sequence, which a JavaScript
// reader would not.
func decodeUTF8Lenient(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var builder strings.Builder
	for index := 0; index < len(data); {
		point, size := utf8.DecodeRune(data[index:])
		if point != utf8.RuneError || size != 1 {
			builder.WriteRune(point)
			index += size
			continue
		}
		index += maximalInvalidPrefix(data[index:])
		builder.WriteRune(utf8.RuneError)
	}
	return builder.String()
}

// maximalInvalidPrefix returns how many bytes form the maximal subpart of an
// ill-formed sequence at the start of data (Unicode section 3.9, U+FFFD
// substitution).
func maximalInvalidPrefix(data []byte) int {
	lead := data[0]
	var need int
	lower, upper := byte(0x80), byte(0xbf)
	switch {
	case lead >= 0xc2 && lead <= 0xdf:
		need = 1
	case lead == 0xe0:
		need, lower = 2, 0xa0
	case lead >= 0xe1 && lead <= 0xec, lead == 0xee, lead == 0xef:
		need = 2
	case lead == 0xed:
		need, upper = 2, 0x9f
	case lead == 0xf0:
		need, lower = 3, 0x90
	case lead >= 0xf1 && lead <= 0xf3:
		need = 3
	case lead == 0xf4:
		need, upper = 3, 0x8f
	default:
		return 1
	}
	size := 1
	for position := 0; position < need && size < len(data); position++ {
		low, high := byte(0x80), byte(0xbf)
		if position == 0 {
			low, high = lower, upper
		}
		if data[size] < low || data[size] > high {
			break
		}
		size++
	}
	return size
}

// parseCertTime reads a UTCTime or GeneralizedTime leniently: seconds are
// optional, a missing "Z" means UTC, a numeric offset is applied, and a
// fraction of a second is dropped. ok is false when no time can be read.
func parseCertTime(value tlv) (time.Time, bool) {
	if value.class != classUniversal || (value.tag != tagUTCTime && value.tag != tagGeneralizedTime) {
		return time.Time{}, false
	}
	text := string(value.content)
	digits := 12
	yearDigits := 2
	if value.tag == tagGeneralizedTime {
		digits, yearDigits = 14, 4
	}
	position := 0
	number := func(count int) (int, bool) {
		if position+count > len(text) {
			return 0, false
		}
		parsed := 0
		for _, character := range text[position : position+count] {
			if character < '0' || character > '9' {
				return 0, false
			}
			parsed = parsed*10 + int(character-'0')
		}
		position += count
		return parsed, true
	}
	year, ok := number(yearDigits)
	if !ok {
		return time.Time{}, false
	}
	if yearDigits == 2 {
		if year >= 50 {
			year += 1900
		} else {
			year += 2000
		}
	}
	month, okMonth := number(2)
	day, okDay := number(2)
	hour, okHour := number(2)
	minute, okMinute := number(2)
	if !okMonth || !okDay || !okHour || !okMinute {
		return time.Time{}, false
	}
	second := 0
	if position+2 <= len(text) && text[position] >= '0' && text[position] <= '9' {
		if second, ok = number(2); !ok {
			return time.Time{}, false
		}
	}
	_ = digits
	if position < len(text) && (text[position] == '.' || text[position] == ',') {
		position++
		for position < len(text) && text[position] >= '0' && text[position] <= '9' {
			position++
		}
	}
	offset := 0
	if position < len(text) {
		switch text[position] {
		case 'Z':
			position++
		case '+', '-':
			sign := 1
			if text[position] == '-' {
				sign = -1
			}
			position++
			offsetHours, okH := number(2)
			offsetMinutes := 0
			if position < len(text) {
				var okM bool
				if offsetMinutes, okM = number(2); !okM {
					return time.Time{}, false
				}
			}
			if !okH {
				return time.Time{}, false
			}
			offset = sign * (offsetHours*3600 + offsetMinutes*60)
		default:
			return time.Time{}, false
		}
	}
	if position != len(text) || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 {
		return time.Time{}, false
	}
	parsed := time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC)
	if parsed.Day() != day {
		return time.Time{}, false
	}
	return parsed.Add(-time.Duration(offset) * time.Second), true
}

// renderName renders an RDNSequence the way crypto/x509 renders a parsed
// certificate's subject, so a lenient and a parsed certificate print alike.
func renderName(sequence pkix.RDNSequence) (string, pkix.Name) {
	var name pkix.Name
	name.FillFromRDNSequence(&sequence)
	return name.String(), name
}

// certificateNameFrom applies the name rule to a lenient subject: the common
// name, else the first subject value that is a non-blank string, else the
// file's basename.
func lenientCertificateName(subject pkix.RDNSequence, relPath string) string {
	_, name := renderName(subject)
	if name.CommonName != "" {
		return name.CommonName
	}
	for _, value := range name.Names {
		if text, ok := value.Value.(string); ok && strings.TrimSpace(text) != "" {
			return text
		}
	}
	return baseName(relPath)
}

// unreadableCertificateName is the name of an entry that could not be read:
// the file's basename and the entry's 1-based position among the certificate
// entries of that file or container.
func unreadableCertificateName(relPath string, position int) string {
	return fmt.Sprintf("%s#%d", baseName(relPath), position)
}

// strictPEMBody decodes the body of a PEM block that eachPEMBlock isolated,
// by the strict rules of RFC 7468: only base64 alphabet characters and
// whitespace, valid padding. RFC 1421 header lines ("Name: value" before the
// base64) are skipped, as encoding/pem skips them. Node's Buffer.from
// silently drops invalid characters, which is why this check is explicit.
func strictPEMBody(text []byte) ([]byte, bool) {
	newline := strings.IndexByte(string(text), '\n')
	endMarker := strings.LastIndex(string(text), "-----END ")
	if newline < 0 || endMarker < newline {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(text[newline+1:endMarker]), "\r", ""), "\n")
	headerEnd := 0
	for headerEnd < len(lines) && strings.Contains(lines[headerEnd], ":") {
		headerEnd++
	}
	if headerEnd > 0 && headerEnd < len(lines) && strings.TrimSpace(lines[headerEnd]) == "" {
		headerEnd++
	}
	var joined strings.Builder
	for _, line := range lines[headerEnd:] {
		joined.WriteString(strings.Map(func(character rune) rune {
			if character == ' ' || character == '\t' {
				return -1
			}
			return character
		}, line))
	}
	decoded, err := base64.StdEncoding.DecodeString(joined.String())
	if err != nil || len(decoded) == 0 {
		return nil, false
	}
	return decoded, true
}

// x509Parse is crypto/x509's ParseCertificate. The error is only ever mapped
// to a code, never copied into the report: Go's messages can carry the
// content of the certificate (a SAN URI, for instance).
func x509Parse(der []byte) (*x509.Certificate, error) {
	return x509.ParseCertificate(der)
}

func isASCII(data []byte) bool {
	for _, b := range data {
		if b >= 0x80 {
			return false
		}
	}
	return true
}
