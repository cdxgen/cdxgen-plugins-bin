package main

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// Checks on the first bytes of a file, or of a DER element, that read element
// headers only. They follow lib/inventory/certificateEntries.js and
// keyMaterial.js of cdxgen, so both readers choose the same files.

const openSSHMagic = "openssh-key-v1\x00"

// headElement is the header of an element that need not end inside the data.
// next is where the element ends, which may lie past the end of the data; it
// is -1 for an indefinite length whose end is not in the data.
type headElement struct {
	identifier   byte
	contentStart int64
	next         int64
}

// peekElement reads the header of the element at offset.
func peekElement(data []byte, offset int64) (headElement, bool) {
	size := int64(len(data))
	if offset < 0 || offset > size-2 {
		return headElement{}, false
	}
	element := headElement{identifier: data[offset], contentStart: offset + 2, next: -1}
	first := data[offset+1]
	switch {
	case first == 0x80:
		if _, rest, err := readTLV(data[offset:]); err == nil {
			element.next = size - int64(len(rest))
		}
	case first < 0x80:
		element.next = element.contentStart + int64(first)
	default:
		count := int64(first & 0x7f)
		if count > 4 || offset+2+count > size {
			return headElement{}, false
		}
		var length int64
		for _, octet := range data[offset+2 : offset+2+count] {
			length = length<<8 | int64(octet)
		}
		element.contentStart = offset + 2 + count
		element.next = element.contentStart + length
	}
	return element, true
}

// byteAt reports whether the byte at offset is one of the values.
func byteAt(data []byte, offset int64, values ...byte) bool {
	return offset >= 0 && offset < int64(len(data)) && bytes.IndexByte(values, data[offset]) >= 0
}

// peekAlgorithm returns the element at offset when it is an
// AlgorithmIdentifier.
func peekAlgorithm(data []byte, offset int64) (headElement, bool) {
	algorithm, ok := peekElement(data, offset)
	return algorithm, ok && algorithm.identifier == 0x30 && byteAt(data, algorithm.contentStart, 0x06)
}

// The identifier octets of UTCTime and GeneralizedTime.
const identifierUTCTime, identifierGeneralizedTime byte = 0x17, 0x18

// looksLikeRevocationList reports whether data begins like a CertificateList
// (RFC 5280 section 5.1): SEQUENCE { SEQUENCE { version INTEGER OPTIONAL,
// signature AlgorithmIdentifier, issuer Name, thisUpdate Time. With a version
// it starts like a version 1 certificate, and the Time that follows the
// issuer, where a certificate has the validity SEQUENCE, tells the two apart.
func looksLikeRevocationList(data []byte) bool {
	outer, ok := peekElement(data, 0)
	if !ok || outer.identifier != 0x30 {
		return false
	}
	tbs, ok := peekElement(data, outer.contentStart)
	if !ok || tbs.identifier != 0x30 {
		return false
	}
	offset := tbs.contentStart
	if version, ok := peekElement(data, offset); ok && version.identifier == 0x02 {
		if version.next != version.contentStart+1 {
			return false
		}
		offset = version.next
	}
	algorithm, ok := peekAlgorithm(data, offset)
	if !ok {
		return false
	}
	issuer, ok := peekElement(data, algorithm.next)
	return ok && issuer.identifier == 0x30 && byteAt(data, issuer.next, identifierUTCTime, identifierGeneralizedTime)
}

// looksLikeCertificateHead reports whether head is the start of a DER or BER
// certificate: SEQUENCE { SEQUENCE { [0] version OPTIONAL, serial INTEGER,
// signature AlgorithmIdentifier, issuer Name, validity SEQUENCE { Time. The
// head may end before the certificate does; an issuer that runs past it is
// accepted when it starts like a name.
func looksLikeCertificateHead(head []byte) bool {
	outer, ok := peekElement(head, 0)
	if !ok || outer.identifier != 0x30 {
		return false
	}
	tbs, ok := peekElement(head, outer.contentStart)
	if !ok || tbs.identifier != 0x30 || (outer.next >= 0 && tbs.next > outer.next) {
		return false
	}
	serial, ok := peekElement(head, tbs.contentStart)
	if ok && serial.identifier == 0xa0 {
		if !byteAt(head, serial.contentStart, 0x02) {
			return false
		}
		serial, ok = peekElement(head, serial.next)
	}
	if !ok || serial.identifier != 0x02 || serial.next <= serial.contentStart {
		return false
	}
	algorithm, ok := peekAlgorithm(head, serial.next)
	if !ok {
		return false
	}
	issuer, ok := peekElement(head, algorithm.next)
	if !ok || issuer.identifier != 0x30 {
		return false
	}
	if issuer.next >= 0 && issuer.next < int64(len(head)) {
		validity, ok := peekElement(head, issuer.next)
		return ok && validity.identifier == 0x30 && byteAt(head, validity.contentStart, identifierUTCTime, identifierGeneralizedTime)
	}
	name, ok := peekElement(head, issuer.contentStart)
	if !ok || name.identifier != 0x31 {
		return false
	}
	attribute, ok := peekElement(head, name.contentStart)
	return ok && attribute.identifier == 0x30 && byteAt(head, attribute.contentStart, 0x06)
}

// elementOID names an OBJECT IDENTIFIER element, "" for any other.
func elementOID(element tlv) string {
	if !element.universal(tagOID) {
		return ""
	}
	oid, _ := dottedOID(element.content)
	return oid
}

const (
	oidSignedData = "1.2.840.113549.1.7.2"
	oidData       = "1.2.840.113549.1.7.1"
)

// looksLikePFX reports whether the elements after a PFX header are version
// INTEGER and authSafe ContentInfo of type data (RFC 7292 section 4). Only the
// header of authSafe is read, since a store is larger than a file head.
func looksLikePFX(content []byte) bool {
	version, rest, err := readTLV(content)
	if err != nil || !version.universal(tagInteger) {
		return false
	}
	authSafe, ok := headerContent(rest, 0x30)
	if !ok {
		return false
	}
	contentType, _, err := readTLV(authSafe)
	return err == nil && elementOID(contentType) == oidData
}

// headNamesDERContainer reports whether a head starts a PKCS#7 SignedData or a
// PKCS#12 PFX.
func headNamesDERContainer(head []byte) bool {
	content, ok := headerContent(head, 0x30)
	if !ok {
		return false
	}
	first, _, err := readTLV(content)
	if err != nil {
		return false
	}
	return elementOID(first) == oidSignedData || looksLikePFX(content)
}

// bareKeyAlgorithmOIDs are the key algorithms a bare PKCS#8 or SPKI head is
// recognised by.
var bareKeyAlgorithmOIDs = map[string]bool{
	oidRSAEncryption: true, "1.2.840.113549.1.1.7": true, oidRSAPSS: true,
	"1.2.840.113549.1.3.1": true, oidDSA: true, oidECPublicKey: true,
	oidX25519: true, oidX448: true, oidEd25519: true, oidEd448: true,
	"2.16.840.1.101.3.4.4.1": true, "2.16.840.1.101.3.4.4.2": true, "2.16.840.1.101.3.4.4.3": true,
	"2.16.840.1.101.3.4.3.17": true, "2.16.840.1.101.3.4.3.18": true, "2.16.840.1.101.3.4.3.19": true,
}

// leadingOID returns the OID an AlgorithmIdentifier starts with, "" when there
// is none.
func leadingOID(algorithm tlv) string {
	oid, _, err := readTLV(algorithm.content)
	if err != nil {
		return ""
	}
	return elementOID(oid)
}

// isPasswordEncryption reports whether an OID is a password-based encryption
// scheme of PKCS#5 (RFC 8018) or PKCS#12 (RFC 7292 appendix C).
func isPasswordEncryption(oid string) bool {
	return strings.HasPrefix(oid, "1.2.840.113549.1.5.") || strings.HasPrefix(oid, "1.2.840.113549.1.12.1.")
}

func smallInteger(element tlv) int {
	if !element.universal(tagInteger) || len(element.content) != 1 {
		return -1
	}
	return int(element.content[0])
}

// headNamesBareKeyDER reports whether a head starts a bare DER key: PKCS#8,
// encrypted or not, PKCS#1, SEC 1 or SPKI. A hit only earns the file a full
// read. Of the element that holds a PKCS#8 or SPKI key only the tag is looked
// at, since a large key ends after the head.
func headNamesBareKeyDER(head []byte) bool {
	content, ok := headerContent(head, 0x30)
	if !ok {
		return false
	}
	first, rest, err := readTLV(content)
	if err != nil {
		return false
	}
	if first.universal(tagSequence) {
		oid := leadingOID(first)
		return (bareKeyAlgorithmOIDs[oid] && byteAt(rest, 0, tagBitString)) ||
			(isPasswordEncryption(oid) && byteAt(rest, 0, tagOctetString))
	}
	version := smallInteger(first)
	second, after, err := readTLV(rest)
	if version < 0 || err != nil {
		return false
	}
	if version <= 1 && second.universal(tagSequence) && bareKeyAlgorithmOIDs[leadingOID(second)] {
		return byteAt(after, 0, tagOctetString)
	}
	if version == 1 {
		return second.universal(tagOctetString)
	}
	if version != 0 || !second.universal(tagInteger) {
		return false
	}
	// PKCS#1 and DSA: the version and at least three more INTEGERs.
	integers := 2
	for ; integers < 4; integers++ {
		var next tlv
		if next, after, err = readTLV(after); err != nil || !next.universal(tagInteger) {
			break
		}
	}
	return integers >= 4
}

// openPGPKeyPacketHead reports whether a head starts a binary OpenPGP key: a
// key packet (RFC 9580 section 4.3) with a plausible length, a version from 3
// to 6 and a public-key algorithm the RFC defines.
func openPGPKeyPacketHead(head []byte) bool {
	if len(head) < 2 || head[0]&0x80 == 0 {
		return false
	}
	newFormat := head[0]&0x40 != 0
	tag := int(head[0] & 0x3f)
	if !newFormat {
		tag = int(head[0]>>2) & 0x0f
	}
	if tag != 5 && tag != 6 && tag != 7 && tag != 14 {
		return false
	}
	start, length := openPGPPacketBounds(head, newFormat)
	if start == 0 || length < 6 || length > 65535 {
		return false
	}
	if start >= len(head) || head[start] < 3 || head[start] > 6 {
		return false
	}
	algorithm := start + 5
	if head[start] == 3 {
		algorithm = start + 7
	}
	return algorithm < len(head) && bytes.IndexByte([]byte{1, 2, 3, 16, 17, 18, 19, 22, 25, 26, 27, 28}, head[algorithm]) >= 0
}

// openPGPPacketBounds returns where the body of a packet starts and how long
// it is; start is 0 for a partial or indeterminate length.
func openPGPPacketBounds(head []byte, newFormat bool) (start int, length uint64) {
	first := int(head[1])
	if newFormat {
		switch {
		case first < 192:
			return 2, uint64(first)
		case first < 224 && len(head) >= 3:
			return 3, uint64((first-192)*256 + int(head[2]) + 192)
		case first == 255 && len(head) >= 6:
			return 6, uint64(binary.BigEndian.Uint32(head[2:]))
		}
		return 0, 0
	}
	switch kind := head[0] & 0x03; {
	case kind == 0:
		return 2, uint64(first)
	case kind == 1 && len(head) >= 3:
		return 3, uint64(binary.BigEndian.Uint16(head[1:]))
	case kind == 2 && len(head) >= 5:
		return 5, uint64(binary.BigEndian.Uint32(head[1:]))
	}
	return 0, 0
}

// javaKeystorePrefix names the Java keystore format from the first two bytes,
// which is all a truncated or damaged header may have left.
func javaKeystorePrefix(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	switch binary.BigEndian.Uint16(data) {
	case jksMagic >> 16:
		return "JKS", true
	case jceksMagic >> 16:
		return "JCEKS", true
	}
	return "", false
}

// pemLeadBytes is how far into a file a PEM header may start after a byte
// order mark and white space.
const pemLeadBytes = 64

func startsWithPEMHeader(head []byte) bool {
	rest := bytes.TrimPrefix(head[:min(len(head), pemLeadBytes+len("-----BEGIN "))], []byte("\xef\xbb\xbf"))
	return bytes.HasPrefix(bytes.TrimLeft(rest, " \t\r\n\v\f"), []byte("-----BEGIN "))
}

// looksLikeKeyMaterial reports whether the first bytes of a file name key
// material: a Java keystore, an OpenSSH container, a PEM header, an OpenPGP
// key packet, a DER certificate, a PKCS#7 or PKCS#12 container or a bare DER
// key.
func looksLikeKeyMaterial(head []byte) bool {
	if len(head) == 0 {
		return false
	}
	if _, ok := javaKeystorePrefix(head); ok || bytes.HasPrefix(head, []byte(openSSHMagic)) {
		return true
	}
	if startsWithPEMHeader(head) || openPGPKeyPacketHead(head) {
		return true
	}
	return head[0] == 0x30 && (looksLikeCertificateHead(head) || headNamesDERContainer(head) || headNamesBareKeyDER(head))
}
