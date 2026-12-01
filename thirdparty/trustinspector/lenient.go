package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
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
	extensionsOK    bool
}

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

// algorithmOID reads an AlgorithmIdentifier's OID.
func algorithmIdentifier(element tlv) (oid string, parameters *tlv, ok bool) {
	children, ok := sequenceChildren(element)
	if !ok || len(children) == 0 || len(children) > 2 || !children[0].universal(tagOID) {
		return "", nil, false
	}
	oid, ok = dottedOID(children[0].content)
	if !ok {
		return "", nil, false
	}
	if len(children) == 2 {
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
	parts, ok := sequenceChildren(outer)
	if !ok || len(parts) != 3 || !parts[1].universal(tagSequence) || !parts[2].universal(tagBitString) || len(parts[2].content) < 1 {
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
	times, ok := sequenceChildren(validity)
	if !ok || len(times) != 2 {
		return errTLV
	}
	spkiParts, ok := sequenceChildren(spki)
	if !ok || len(spkiParts) != 2 || !spkiParts[1].universal(tagBitString) {
		return errTLV
	}
	if _, _, ok := algorithmIdentifier(spkiParts[0]); !ok {
		return errTLV
	}
	for _, extra := range children[index+6:] {
		switch {
		case extra.is(classContext, 1) || extra.is(classContext, 2):
		case extra.is(classContext, 3) && extra.constructed:
			c.extensionsIndex = indexOfElement(children, extra)
		default:
			return errTLV
		}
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

func indexOfElement(elements []tlv, target tlv) int {
	for index, element := range elements {
		if len(element.full) > 0 && &element.full[0] == &target.full[0] {
			return index
		}
	}
	return -1
}

// readExtensions reads the [3] extensions list into entries. extensionsOK is
// false when the list is damaged; the entries read before the damage are kept.
func (c *lenientCert) readExtensions() {
	if c.extensionsIndex < 0 {
		c.extensionsOK = true
		return
	}
	wrapper, err := c.tbsChildren[c.extensionsIndex].children()
	if err != nil || len(wrapper) != 1 {
		return
	}
	list, ok := sequenceChildren(wrapper[0])
	if !ok {
		return
	}
	for _, item := range list {
		parts, ok := sequenceChildren(item)
		if !ok || len(parts) < 2 || len(parts) > 3 || !parts[0].universal(tagOID) {
			return
		}
		oid, ok := dottedOID(parts[0].content)
		if !ok {
			return
		}
		entry := extensionEntry{oid: oid, full: item.full}
		valueIndex := 1
		if len(parts) == 3 {
			if !parts[1].universal(tagBoolean) || len(parts[1].content) != 1 {
				return
			}
			entry.critical = parts[1].content[0] != 0
			valueIndex = 2
		}
		if !parts[valueIndex].universal(tagOctetString) {
			return
		}
		entry.value = parts[valueIndex].content
		c.extensions = append(c.extensions, entry)
	}
	c.extensionsOK = true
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

// basicConstraints reads BasicConstraints (RFC 5280 section 4.2.1.9). ok is
// false when the extension is absent or does not parse.
func (c *lenientCert) basicConstraints() (isCA bool, pathLen *int, ok bool) {
	ext := c.extension("2.5.29.19")
	if ext == nil {
		return false, nil, false
	}
	sequence, rest, err := readTLV(ext.value)
	if err != nil || len(rest) != 0 {
		return false, nil, false
	}
	children, isSequence := sequenceChildren(sequence)
	if !isSequence {
		return false, nil, false
	}
	for _, child := range children {
		switch {
		case child.universal(tagBoolean) && len(child.content) == 1:
			isCA = child.content[0] != 0
		case child.universal(tagInteger) && len(child.content) > 0 && len(child.content) <= 4:
			value := int(bigIntFromContent(child.content).Int64())
			if value < 0 {
				return false, nil, false
			}
			pathLen = &value
		default:
			return false, nil, false
		}
	}
	return isCA, pathLen, true
}

// dnsNames reads the dNSName entries of SubjectAltName.
func (c *lenientCert) dnsNames() []string {
	ext := c.extension("2.5.29.17")
	if ext == nil {
		return nil
	}
	sequence, rest, err := readTLV(ext.value)
	if err != nil || len(rest) != 0 {
		return nil
	}
	children, ok := sequenceChildren(sequence)
	if !ok {
		return nil
	}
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

// nameValue decodes an attribute value by its string type, without refusing
// invalid content: UTF8String, PrintableString, IA5String, NumericString and
// VisibleString are read as UTF-8 with invalid bytes replaced by U+FFFD (as a
// WHATWG TextDecoder does), TeletexString as Latin-1, BMPString as UTF-16BE
// (a dangling odd byte becomes U+FFFD) and UniversalString as UTF-32BE. A
// value of any other type is its content in lowercase hex.
func nameValue(value tlv) string {
	if value.class != classUniversal {
		return hex.EncodeToString(value.content)
	}
	switch value.tag {
	case tagUTF8String, tagPrintableString, tagIA5String, tagNumericString, tagVisibleString:
		return decodeUTF8Lenient(value.content)
	case tagTeletexString:
		runes := make([]rune, len(value.content))
		for index, octet := range value.content {
			runes[index] = rune(octet)
		}
		return string(runes)
	case tagBMPString:
		units := make([]uint16, 0, len(value.content)/2)
		for index := 0; index+1 < len(value.content); index += 2 {
			units = append(units, uint16(value.content[index])<<8|uint16(value.content[index+1]))
		}
		text := string(utf16.Decode(units))
		if len(value.content)%2 != 0 {
			text += "�"
		}
		return text
	case tagUniversalString:
		var builder strings.Builder
		for index := 0; index+3 < len(value.content); index += 4 {
			point := rune(uint32(value.content[index])<<24 | uint32(value.content[index+1])<<16 | uint32(value.content[index+2])<<8 | uint32(value.content[index+3]))
			if !utf8.ValidRune(point) {
				point = utf8.RuneError
			}
			builder.WriteRune(point)
		}
		if len(value.content)%4 != 0 {
			builder.WriteRune(utf8.RuneError)
		}
		return builder.String()
	}
	return hex.EncodeToString(value.content)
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
