package main

import (
	"errors"
	"math/big"
)

// A small BER/DER element walker. encoding/asn1 refuses BER lengths and any
// element it cannot map onto a Go type, which is what hides certificates that
// OpenSSL still reads; this walker only locates elements, so a damaged
// certificate can still be inspected field by field. It is bounded: nesting
// of indefinite-length elements is limited by maxTLVDepth, and an element
// never reads past the buffer it was found in.

const (
	maxTLVDepth     = 32
	maxTLVChildren  = 100000
	maxCertElements = 20000
)

var errTLV = errors.New("malformed ASN.1 element")

const (
	classUniversal = 0
	classContext   = 2
)

// ASN.1 universal tags used by the certificate walk.
const (
	tagBoolean         = 1
	tagInteger         = 2
	tagBitString       = 3
	tagOctetString     = 4
	tagNull            = 5
	tagOID             = 6
	tagUTF8String      = 12
	tagSequence        = 16
	tagSet             = 17
	tagNumericString   = 18
	tagPrintableString = 19
	tagTeletexString   = 20
	tagIA5String       = 22
	tagUTCTime         = 23
	tagGeneralizedTime = 24
	tagVisibleString   = 26
	tagUniversalString = 28
	tagBMPString       = 30
)

// tlv is one element: its identifier, and where it sits in the buffer.
type tlv struct {
	class       int
	tag         int
	constructed bool
	// full is the element exactly as stored (header, content and, for an
	// indefinite length, the end-of-contents octets). content excludes the
	// header and the end-of-contents octets.
	full    []byte
	content []byte
	// ber is set when this element's own length uses a form DER forbids: a
	// non-minimal long form, or the indefinite form.
	ber bool
}

func (t tlv) is(class, tag int) bool { return t.class == class && t.tag == tag }

func (t tlv) universal(tag int) bool { return t.class == classUniversal && t.tag == tag }

// readTLV reads the element at the start of data and returns the bytes after
// it.
func readTLV(data []byte) (tlv, []byte, error) {
	return readTLVDepth(data, 0)
}

func readTLVDepth(data []byte, depth int) (element tlv, rest []byte, err error) {
	if depth > maxTLVDepth || len(data) < 2 {
		return tlv{}, nil, errTLV
	}
	identifier := data[0]
	element.class = int(identifier >> 6)
	element.constructed = identifier&0x20 != 0
	element.tag = int(identifier & 0x1f)
	position := 1
	if element.tag == 0x1f {
		element.tag = 0
		for {
			if position >= len(data) || position > 5 {
				return tlv{}, nil, errTLV
			}
			octet := data[position]
			position++
			element.tag = element.tag<<7 | int(octet&0x7f)
			if octet&0x80 == 0 {
				break
			}
		}
	}
	if position >= len(data) {
		return tlv{}, nil, errTLV
	}
	first := data[position]
	position++
	switch {
	case first < 0x80:
		return finishTLV(element, data, position, int(first))
	case first == 0x80:
		if !element.constructed {
			return tlv{}, nil, errTLV
		}
		element.ber = true
		// Indefinite length: read children until the end-of-contents octets.
		cursor := position
		for count := 0; ; count++ {
			if cursor+2 > len(data) || count > maxTLVChildren {
				return tlv{}, nil, errTLV
			}
			if data[cursor] == 0 && data[cursor+1] == 0 {
				element.content = data[position:cursor]
				element.full = data[:cursor+2]
				return element, data[cursor+2:], nil
			}
			_, remaining, childErr := readTLVDepth(data[cursor:], depth+1)
			if childErr != nil {
				return tlv{}, nil, childErr
			}
			cursor = len(data) - len(remaining)
		}
	case first == 0xff:
		return tlv{}, nil, errTLV
	}
	count := int(first & 0x7f)
	if count > 4 || position+count > len(data) {
		return tlv{}, nil, errTLV
	}
	length := 0
	for _, octet := range data[position : position+count] {
		length = length<<8 | int(octet)
	}
	if data[position] == 0 || (count == 1 && length < 0x80) {
		element.ber = true
	}
	return finishTLV(element, data, position+count, length)
}

func finishTLV(element tlv, data []byte, headerEnd, length int) (tlv, []byte, error) {
	if length < 0 || length > len(data)-headerEnd {
		return tlv{}, nil, errTLV
	}
	end := headerEnd + length
	element.full = data[:end]
	element.content = data[headerEnd:end]
	return element, data[end:], nil
}

// children reads the elements of a constructed element.
func (t tlv) children() ([]tlv, error) {
	if !t.constructed {
		return nil, errTLV
	}
	var elements []tlv
	remaining := t.content
	for len(remaining) > 0 {
		if len(elements) >= maxTLVChildren {
			return nil, errTLV
		}
		element, rest, err := readTLV(remaining)
		if err != nil {
			return nil, err
		}
		elements = append(elements, element)
		remaining = rest
	}
	return elements, nil
}

// containsBER reports whether the element or any element inside it uses a
// BER-only length form. Primitive content is not descended into, so a DER
// element wrapped in an OCTET STRING (an extension value) is not looked at.
func (t tlv) containsBER() bool {
	budget := maxCertElements
	return t.berWalk(&budget, 0)
}

func (t tlv) berWalk(budget *int, depth int) bool {
	if t.ber {
		return true
	}
	if !t.constructed || depth > maxTLVDepth*2 {
		return false
	}
	remaining := t.content
	for len(remaining) > 0 {
		*budget--
		if *budget < 0 {
			return false
		}
		child, rest, err := readTLV(remaining)
		if err != nil {
			return false
		}
		if child.berWalk(budget, depth+1) {
			return true
		}
		remaining = rest
	}
	return false
}

// bigInt reads an INTEGER's content as a two's complement number, however
// many octets it has and whether or not they are minimal.
func bigIntFromContent(content []byte) *big.Int {
	value := new(big.Int).SetBytes(content)
	if len(content) > 0 && content[0]&0x80 != 0 {
		value.Sub(value, new(big.Int).Lsh(big.NewInt(1), uint(len(content))*8))
	}
	return value
}

// encodeDERLength and encodeDERElement build definite-length DER, which the
// extension search needs to re-assemble a certificate.
func encodeDERLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var octets []byte
	for value := length; value > 0; value >>= 8 {
		octets = append([]byte{byte(value & 0xff)}, octets...)
	}
	return append([]byte{0x80 | byte(len(octets))}, octets...)
}

func encodeDERElement(identifier byte, parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	content := make([]byte, 0, size)
	for _, part := range parts {
		content = append(content, part...)
	}
	encoded := append([]byte{identifier}, encodeDERLength(len(content))...)
	return append(encoded, content...)
}
