package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"math/big"
)

// Public-key identity read from the SubjectPublicKeyInfo (RFC 5280 section
// 4.1.2.7), by the same rules for parsed and lenient certificates, so a key
// has one name whichever reader saw it. crypto/x509's own key types are not
// used for naming: Go does not implement every curve (a brainpoolP256r1 or
// secp256k1 key would have no name), and it names every EC key by its size
// alone (ECDSA-P256 for a secp256k1 or SM2 key, which a policy keyed on the
// name would count as NIST P-256).

// maxRecordedExponentBits caps the RSA public exponent that is written out
// in full; a wider one is recorded as "oversized".
const maxRecordedExponentBits = 4096

const (
	oidRSAEncryption = "1.2.840.113549.1.1.1"
	oidRSAPSS        = "1.2.840.113549.1.1.10"
	oidDSA           = "1.2.840.10040.4.1"
	oidECPublicKey   = "1.2.840.10045.2.1"
	oidEd25519       = "1.3.101.112"
	oidEd448         = "1.3.101.113"
	oidX25519        = "1.3.101.110"
	oidX448          = "1.3.101.111"
)

// spkiInfo is what the SubjectPublicKeyInfo says about the key.
type spkiInfo struct {
	oid  string
	name string
	bits int
	// algorithm is the short key-type name ("RSA", "ECDSA", ...).
	algorithm string
	// exponent is the public exponent of an RSA or RSA-PSS key when it is a
	// positive INTEGER, else nil.
	exponent *big.Int
	// exponentNonMinimal is true when the RSA public exponent INTEGER is not
	// minimally encoded, which crypto/x509 refuses (checkASN1Integer) with
	// the same message it gives for an exponent that does not fit an int.
	exponentNonMinimal bool
	// pub is a key crypto/x509 can verify signatures with, when one can be
	// built (otherwise nil).
	pub crypto.PublicKey
	// keyBody is the BIT STRING content of the subjectPublicKey, when it is
	// byte-aligned. The routed verifiers read the raw stateful, ML-DSA,
	// SLH-DSA and SM2 keys out of it.
	keyBody []byte
	// unusedBits is true when the subjectPublicKey BIT STRING does not end on
	// an octet boundary. Every key type is a whole number of octets, and
	// crypto/x509 shifts such a key right before it reads it.
	unusedBits bool
	// hasParameters is true when the AlgorithmIdentifier has parameters, and
	// explicitParameters when those of an EC key are ECParameters instead of
	// a named curve.
	hasParameters      bool
	explicitParameters bool
	// parameterSet names the parameter set a stateful key states in its
	// body, in the spelling data/crypto-pq-algorithms.json keys use. The SPKI algorithm OID alone names the family; RFC 9708
	// and RFC 9802 put the set in the key.
	parameterSet string
}

// rsaPublicExponent renders the exponent for the report: decimal, or
// "oversized" past maxRecordedExponentBits.
func (k spkiInfo) rsaPublicExponent() string {
	if k.exponent == nil {
		return ""
	}
	if k.exponent.BitLen() > maxRecordedExponentBits {
		return "oversized"
	}
	return k.exponent.String()
}

// parseSPKI reads a SubjectPublicKeyInfo element. It never fails: a key it
// cannot read keeps the best name the algorithm allows.
func parseSPKI(spki []byte) spkiInfo {
	info := spkiInfo{}
	element, _, err := readTLV(spki)
	if err != nil {
		return info
	}
	parts, ok := leadingChildren(element, 2)
	if !ok || len(parts) != 2 {
		return info
	}
	info.unusedBits = parts[1].universal(tagBitString) && len(parts[1].content) >= 1 && parts[1].content[0] != 0
	oid, parameters, ok := algorithmIdentifier(parts[0])
	if !ok {
		return info
	}
	info.oid = oid
	info.hasParameters = parameters != nil
	var keyBytes []byte
	keyOK := parts[1].universal(tagBitString) && len(parts[1].content) >= 1 && parts[1].content[0] == 0
	if keyOK {
		keyBytes = parts[1].content[1:]
		info.keyBody = keyBytes
	}
	if name, isPQ := pqAlgorithmName(oid); isPQ {
		info.name, info.algorithm = name, name
		info.parameterSet = statefulParameterSet(oid, keyBytes)
		return info
	}
	switch oid {
	case oidRSAEncryption, oidRSAPSS:
		info.algorithm = "RSA"
		prefix := "RSA"
		if oid == oidRSAPSS {
			prefix = "RSA-PSS"
		}
		info.name = prefix
		modulus, exponent, nonMinimal := rsaKeyFields(keyBytes, keyOK)
		info.exponentNonMinimal = nonMinimal
		if exponent != nil && exponent.Sign() > 0 {
			info.exponent = exponent
		}
		if modulus != nil && modulus.Sign() > 0 {
			info.bits = modulus.BitLen()
			info.name = fmt.Sprintf("%s-%d", prefix, info.bits)
			if oid == oidRSAEncryption && info.exponent != nil && info.exponent.IsInt64() && info.exponent.Int64() < 1<<31 {
				info.pub = &rsa.PublicKey{N: modulus, E: int(info.exponent.Int64())}
			}
		}
	case oidDSA:
		info.algorithm, info.name = "DSA", "DSA"
		if parameters != nil {
			if fields, ok := sequenceChildren(*parameters); ok && len(fields) >= 1 && fields[0].universal(tagInteger) {
				if prime := bigIntFromContent(fields[0].content); prime.Sign() > 0 {
					info.bits = prime.BitLen()
					info.name = fmt.Sprintf("DSA-%d", info.bits)
				}
			}
		}
	case oidECPublicKey:
		info.algorithm, info.name = "ECDSA", "ECDSA"
		parseECKey(&info, parameters, keyBytes, keyOK)
	case oidEd25519:
		info.algorithm, info.name, info.bits = "Ed25519", "Ed25519", 256
		if keyOK && len(keyBytes) == ed25519.PublicKeySize {
			info.pub = ed25519.PublicKey(keyBytes)
		}
	case oidEd448:
		info.algorithm, info.name, info.bits = "Ed448", "Ed448", 448
	case oidX25519:
		info.algorithm, info.name, info.bits = "X25519", "X25519", 256
	case oidX448:
		info.algorithm, info.name, info.bits = "X448", "X448", 448
	default:
		info.name = oid
		info.algorithm = oid
	}
	return info
}

// rsaKeyFields reads RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
// out of the BIT STRING content. Data after the SEQUENCE is ignored.
func rsaKeyFields(keyBytes []byte, keyOK bool) (modulus, exponent *big.Int, exponentNonMinimal bool) {
	if !keyOK {
		return nil, nil, false
	}
	sequence, _, err := readTLV(keyBytes)
	if err != nil {
		return nil, nil, false
	}
	fields, ok := sequenceChildren(sequence)
	if !ok || len(fields) != 2 || !fields[0].universal(tagInteger) || !fields[1].universal(tagInteger) {
		return nil, nil, false
	}
	return bigIntFromContent(fields[0].content), bigIntFromContent(fields[1].content), nonMinimalInteger(fields[1].content)
}

// nonMinimalInteger reports whether INTEGER content has a redundant leading
// octet (X.690 section 8.3.2), the test of cryptobyte's checkASN1Integer.
func nonMinimalInteger(content []byte) bool {
	if len(content) < 2 {
		return false
	}
	return (content[0] == 0 && content[1]&0x80 == 0) || (content[0] == 0xff && content[1]&0x80 != 0)
}

var ecCurveByOID = map[string]elliptic.Curve{
	"1.3.132.0.33":        elliptic.P224(),
	"1.2.840.10045.3.1.7": elliptic.P256(),
	"1.3.132.0.34":        elliptic.P384(),
	"1.3.132.0.35":        elliptic.P521(),
}

func parseECKey(info *spkiInfo, parameters *tlv, keyBytes []byte, keyOK bool) {
	pointBits := 0
	if keyOK && len(keyBytes) > 1 && keyBytes[0] == 4 && len(keyBytes)%2 == 1 {
		pointBits = (len(keyBytes) - 1) / 2 * 8
	}
	if parameters == nil {
		info.bits = pointBits
		return
	}
	switch {
	case parameters.universal(tagOID):
		dotted, ok := dottedOID(parameters.content)
		if !ok {
			info.bits = pointBits
			return
		}
		name, bits, known := ecCurve(dotted)
		if !known {
			info.bits = pointBits
			return
		}
		info.name, info.bits = name, bits
		if name == "SM2" {
			info.algorithm = "SM2"
		}
		if curve, ok := ecCurveByOID[dotted]; ok && keyOK {
			if key, err := ecdsa.ParseUncompressedPublicKey(curve, keyBytes); err == nil {
				info.pub = key
			}
		}
	case parameters.universal(tagSequence):
		// ECParameters instead of a named curve (RFC 5480 section 2.1.1
		// forbids them in PKIX): the size is the field's.
		info.explicitParameters = parameters.constructed
		info.bits = explicitFieldBits(*parameters)
	default:
		info.bits = pointBits
	}
}

// explicitFieldBits reads the field size out of ECParameters ::= SEQUENCE {
// version, fieldID, ... } (RFC 3279 section 2.3.5): the prime for a
// prime field, m for a characteristic-two field. 0 when unreadable.
func explicitFieldBits(parameters tlv) int {
	fields, ok := sequenceChildren(parameters)
	if !ok || len(fields) < 2 {
		return 0
	}
	field, ok := sequenceChildren(fields[1])
	if !ok || len(field) < 2 || !field[0].universal(tagOID) {
		return 0
	}
	fieldType, _ := dottedOID(field[0].content)
	switch fieldType {
	case "1.2.840.10045.1.1":
		if field[1].universal(tagInteger) {
			if prime := bigIntFromContent(field[1].content); prime.Sign() > 0 {
				return prime.BitLen()
			}
		}
	case "1.2.840.10045.1.2":
		if characteristic, ok := sequenceChildren(field[1]); ok && len(characteristic) > 0 && characteristic[0].universal(tagInteger) {
			if degree := bigIntFromContent(characteristic[0].content); degree.IsInt64() && degree.Int64() > 0 && degree.Int64() < 1<<16 {
				return int(degree.Int64())
			}
		}
	}
	return 0
}

// signatureAlgorithmByOID maps the signature algorithm OIDs a lenient
// certificate can be checked with to crypto/x509's constants. RSASSA-PSS is
// left out: its hash and salt are in the parameters, and checking it with the
// wrong ones would call a good signature bad.
var signatureAlgorithmByOID = map[string]x509.SignatureAlgorithm{
	"1.2.840.113549.1.1.2":   x509.MD2WithRSA,
	"1.2.840.113549.1.1.4":   x509.MD5WithRSA,
	"1.2.840.113549.1.1.5":   x509.SHA1WithRSA,
	"1.2.840.113549.1.1.11":  x509.SHA256WithRSA,
	"1.2.840.113549.1.1.12":  x509.SHA384WithRSA,
	"1.2.840.113549.1.1.13":  x509.SHA512WithRSA,
	"1.2.840.10040.4.3":      x509.DSAWithSHA1,
	"2.16.840.1.101.3.4.3.2": x509.DSAWithSHA256,
	"1.2.840.10045.4.1":      x509.ECDSAWithSHA1,
	"1.2.840.10045.4.3.2":    x509.ECDSAWithSHA256,
	"1.2.840.10045.4.3.3":    x509.ECDSAWithSHA384,
	"1.2.840.10045.4.3.4":    x509.ECDSAWithSHA512,
	"1.3.101.112":            x509.PureEd25519,
}

// The algorithm OIDs whose keys state their parameter set in the key body
// rather than the algorithm identifier: the HSS/LMS
// identifier of RFC 9708 and the id-xmss and id-xmssmt pair of RFC 9802
// sections 4.2 and 4.3.
const (
	oidHSSLMSSig = "1.2.840.113549.1.9.16.3.17"
	oidXMSSSig   = "1.3.6.1.5.5.7.6.34"
	oidXMSSMTSig = "1.3.6.1.5.5.7.6.35"
)

// statefulParameterSet reads the parameter set name out of a stateful key
// body: u32str(L) || lmskey for HSS/LMS (RFC 9708 section 4), the
// four-octet type code || root || seed for XMSS and XMSS^MT (RFC 9802
// section 5). An unapproved or unreadable set has no name.
func statefulParameterSet(oid string, keyBytes []byte) string {
	switch oid {
	case oidHSSLMSSig:
		return lmsParameterSetName(keyBytes)
	case oidXMSSSig:
		return xmssParameterSetName(false, keyBytes)
	case oidXMSSMTSig:
		return xmssParameterSetName(true, keyBytes)
	}
	return ""
}
