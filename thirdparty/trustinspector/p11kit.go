package main

import (
	"bytes"
	"strings"
)

// Reader for the p11-kit persistence format (the *.p11-kit files of a
// p11-kit trust source, trust/persist.c in p11-kit). A file is a list of
// objects, each a "[p11-kit-object-v1]" line followed by "name: value"
// attributes and PEM blocks. Two kinds of object matter here: a certificate
// with its trust attributes, and an extension stapled to every certificate
// that has a given public key, which p11-kit uses to limit a CA to some
// purposes or to reject it for some.

// p11KitSuffix is the file name suffix p11-kit gives its files.
const p11KitSuffix = ".p11-kit"

const p11KitHeader = "[p11-kit-object-v1]"

// maxP11KitObjects bounds the objects read from one file.
const maxP11KitObjects = 20000

// oidOpenSSLReject is the stapled extension that lists the purposes a
// certificate is rejected for (P11_OID_OPENSSL_REJECT).
const (
	oidOpenSSLReject = "1.3.6.1.4.1.3319.6.10.1"
	oidExtKeyUsage   = "2.5.29.37"
)

// certTrust is what a file says about the trust of a certificate in it.
type certTrust int

const (
	// trustUnstated is a certificate in a format that carries no trust: the
	// place the file is in decides.
	trustUnstated certTrust = iota
	trustAnchor
	// trustNeither is a certificate listed without being trusted or
	// distrusted ("trusted: false").
	trustNeither
	trustDistrusted
)

// p11KitObject is the part of one object the reader needs.
type p11KitObject struct {
	class, objectID     string
	value               []byte
	trusted, distrusted bool
	certificate         *pemBlock
	publicKey           *pemBlock
}

// looksLikeP11Kit reports whether a line of data is the object header.
func looksLikeP11Kit(data []byte) bool {
	return nextP11KitHeader(data, 0) >= 0
}

// nextP11KitHeader returns the offset of the next header line from offset on,
// -1 when there is none.
func nextP11KitHeader(data []byte, offset int) int {
	header := []byte(p11KitHeader)
	for offset < len(data) {
		found := bytes.Index(data[offset:], header)
		if found < 0 {
			return -1
		}
		start := offset + found
		after := start + len(header)
		if (start == 0 || data[start-1] == '\n') && (after == len(data) || data[after] == '\r' || data[after] == '\n') {
			return start
		}
		offset = after
	}
	return -1
}

// parseP11Kit reads the certificates of a p11-kit file with their trust. The
// public keys in the file only name the certificates an extension belongs to
// and are not reported. limited reports that maxP11KitObjects stopped the
// walk.
func parseP11Kit(data []byte) (entries []certEntry, limited bool) {
	type purposes struct{ accepted, rejected []string }
	byKey := map[string]*purposes{}
	start := nextP11KitHeader(data, 0)
	for count := 0; start >= 0; count++ {
		if count >= maxP11KitObjects {
			limited = true
			break
		}
		start += len(p11KitHeader)
		end := nextP11KitHeader(data, start)
		body := data[start:]
		if end >= 0 {
			body = data[start:end]
		}
		start = end
		object := readP11KitObject(body)
		if entry, ok := object.certificateEntry(); ok {
			entries = append(entries, entry)
			continue
		}
		if object.class != "x-certificate-extension" || object.publicKey == nil || (object.objectID != oidExtKeyUsage && object.objectID != oidOpenSSLReject) {
			continue
		}
		spki, ok := strictPEMBody(object.publicKey.text)
		if !ok {
			continue
		}
		key := sha256SumHex(spki)
		if byKey[key] == nil {
			byKey[key] = &purposes{}
		}
		names := extensionPurposes(object.value)
		if object.objectID == oidExtKeyUsage {
			byKey[key].accepted = append(byKey[key].accepted, names...)
		} else {
			byKey[key].rejected = append(byKey[key].rejected, names...)
		}
	}
	for index := range entries {
		if limits := byKey[entries[index].spkiSHA256()]; limits != nil {
			entries[index].trustAcceptedPurposes = uniqueSortedStrings(limits.accepted)
			entries[index].trustRejectedPurposes = uniqueSortedStrings(limits.rejected)
		}
	}
	return entries, limited
}

// readP11KitObject reads the attributes and the PEM blocks of one object.
// Comment lines and attributes the reader does not know are passed over.
func readP11KitObject(body []byte) p11KitObject {
	var object p11KitObject
	var text bytes.Buffer
	for line := range bytes.Lines(body) {
		if line[0] != '#' {
			text.Write(line)
		}
	}
	body = text.Bytes()
	eachPEMBlock(body, func(block pemBlock) {
		switch {
		case block.typ == "CERTIFICATE" && object.certificate == nil:
			object.certificate = &block
		case block.typ == "PUBLIC KEY" && object.publicKey == nil:
			object.publicKey = &block
		}
	})
	for line := range bytes.Lines(body) {
		name, value, ok := strings.Cut(string(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(name) {
		case "class":
			object.class = value
		case "object-id":
			object.objectID = value
		case "trusted":
			object.trusted = value == "true"
		case "x-distrusted":
			object.distrusted = value == "true"
		case "value":
			object.value = p11KitQuoted(value)
		}
	}
	return object
}

// certificateEntry returns the certificate of an object: its PEM block, or
// the quoted DER of a "certificate" object. Distrust wins over trust.
func (o p11KitObject) certificateEntry() (certEntry, bool) {
	var entry certEntry
	switch {
	case o.certificate != nil:
		entry = pemCertificateEntry(*o.certificate)
	case o.class == "certificate" && len(o.value) > 0:
		entry, _ = newCertEntry(o.value, o.value, true)
	default:
		return entry, false
	}
	switch {
	case o.distrusted:
		entry.trust = trustDistrusted
	case o.trusted:
		entry.trust = trustAnchor
	default:
		entry.trust = trustNeither
	}
	return entry, true
}

// p11KitQuoted decodes a quoted value, in which %XX stands for one byte. It
// returns nil for a value that is not quoted or has a broken escape.
func p11KitQuoted(value string) []byte {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return nil
	}
	value = value[1 : len(value)-1]
	decoded := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '%' {
			decoded = append(decoded, value[i])
			continue
		}
		if i+2 >= len(value) {
			return nil
		}
		high, low := hexDigit(value[i+1]), hexDigit(value[i+2])
		if high < 0 || low < 0 {
			return nil
		}
		decoded = append(decoded, byte(high<<4|low))
		i += 2
	}
	return decoded
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// extensionPurposes reads the purposes of a stapled extension: a whole
// Extension (RFC 5280 section 4.1) or only the SEQUENCE OF purposes in it.
func extensionPurposes(value []byte) []string {
	element, _, err := readTLV(value)
	if err != nil {
		return nil
	}
	parts, ok := sequenceChildren(element)
	if !ok {
		return nil
	}
	for _, part := range parts {
		if part.universal(tagOctetString) {
			inner, _, err := readTLV(part.content)
			if err != nil || !inner.universal(tagSequence) {
				return nil
			}
			return purposeNames(inner.content)
		}
	}
	return purposeNames(element.content)
}

// rejectsEveryPurpose reports whether the trust lists of an OpenSSL trusted
// certificate distrust it: nothing is accepted, and any purpose or all of the
// four a CA store knows are rejected. p11-kit writes a distrusted certificate
// this way.
func rejectsEveryPurpose(accepted, rejected []string) bool {
	if len(accepted) > 0 {
		return false
	}
	found := 0
	for _, purpose := range rejected {
		switch purpose {
		case "any":
			return true
		case "serverAuth", "clientAuth", "codeSigning", "emailProtection":
			found++
		}
	}
	return found == 4
}
