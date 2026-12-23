package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
)

// Private keys. What is reported about a key is its public side: the algorithm
// identifier, the size, the curve and, when the file carries the public key,
// the hash of its SubjectPublicKeyInfo. The private values are walked over by
// their lengths only and are never copied into the report, a warning or an
// error. The buffers that held a key are cleared once it has been read.

// keyFacts is what a private key file says about its key. Every field is
// optional: a fact the file does not state stays empty.
type keyFacts struct {
	oid, name, curve, parameterSet, exponent string
	bits                                     int
	// spki is the DER SubjectPublicKeyInfo of the key, only when the file
	// carries the public key.
	spki []byte
	// encrypted is nil when the container does not say.
	encrypted *bool
	// encryptionOID, kdf, cipher, prf and iterations describe how an
	// encrypted container is protected, never the key inside it.
	encryptionOID, kdf, cipher, prf string
	iterations                      int64
}

// apply copies the facts onto a private-key material.
func (f keyFacts) apply(material *trustMaterial) {
	material.KeyAlgorithmOid = f.oid
	material.KeyName = f.name
	material.KeyBits = f.bits
	material.Curve = f.curve
	material.KeyParameterSet = f.parameterSet
	material.RSAPublicExponent = f.exponent
	if f.spki != nil {
		digest := sha256SumBytes(f.spki)
		material.SPKISHA256 = sha256SumHex(f.spki)
		material.SPKISHA256Base64 = base64.StdEncoding.EncodeToString(digest)
	}
	material.KeyEncrypted = f.encrypted
	material.EncryptionAlgorithmOid = f.encryptionOID
	material.KDF = f.kdf
	material.Cipher = f.cipher
	material.PRF = f.prf
	material.KDFIterations = f.iterations
}

func encodeOID(dotted string) []byte {
	oid, ok := parseOIDString(dotted)
	if !ok {
		return nil
	}
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		return nil
	}
	return encoded
}

func algorithmElement(oid string, parameters ...[]byte) []byte {
	return encodeDERElement(0x30, append([][]byte{encodeOID(oid)}, parameters...)...)
}

// keyIdentity names a key the way a certificate's key is named, from its
// AlgorithmIdentifier element and the content of the public key BIT STRING,
// nil when the file does not carry it.
func keyIdentity(algorithm, publicKey []byte) keyFacts {
	bitString := publicKey
	if bitString == nil {
		bitString = []byte{0}
	}
	spki := encodeDERElement(0x30, algorithm, encodeDERElement(0x03, bitString))
	info := parseSPKI(spki)
	facts := keyFacts{
		oid:          info.oid,
		name:         info.name,
		bits:         info.bits,
		parameterSet: info.parameterSet,
		exponent:     info.rsaPublicExponent(),
		curve:        namedCurve(algorithm, info.oid),
	}
	if len(publicKey) > 1 {
		facts.spki = spki
	}
	return facts
}

// namedCurve is the curve of a key in the spelling of the CycloneDX registry,
// as OpenPGP materials spell it.
func namedCurve(algorithm []byte, oid string) string {
	switch oid {
	case oidEd25519:
		return "Ed25519"
	case oidEd448:
		return "Ed448"
	case oidX25519:
		return "X25519"
	case oidX448:
		return "X448"
	case oidECPublicKey:
	default:
		return ""
	}
	element, _, err := readTLV(algorithm)
	if err != nil {
		return ""
	}
	parts, ok := sequenceChildren(element)
	if !ok || len(parts) < 2 {
		return ""
	}
	name, _, known := ecCurve(elementOID(parts[1]))
	switch {
	case !known:
		return ""
	case name == "SM2":
		return registryCurves[elementOID(parts[1])].name
	}
	short := strings.TrimPrefix(name, "ECDSA-")
	if digits, ok := strings.CutPrefix(short, "P"); ok {
		if _, err := strconv.Atoi(digits); err == nil {
			return "P-" + digits
		}
	}
	return short
}

// bitStringContent returns the content of the BIT STRING inside an explicit
// context tag, nil when there is none.
func bitStringContent(element tlv) []byte {
	inner, _, err := readTLV(element.content)
	if err != nil || !inner.universal(tagBitString) {
		return nil
	}
	return inner.content
}

func allIntegers(elements []tlv) bool {
	for _, element := range elements {
		if !element.universal(tagInteger) {
			return false
		}
	}
	return true
}

// derPrivateKey recognises a DER private key from the tags of its outer
// elements and returns the format name the report uses for it, with the facts
// about the key. ok is false for every other structure.
func derPrivateKey(der []byte) (format string, facts keyFacts, ok bool) {
	outer, _, err := readTLV(der)
	if err != nil {
		return "", facts, false
	}
	parts, isSequence := sequenceChildren(outer)
	if !isSequence || len(parts) < 2 {
		return "", facts, false
	}
	switch {
	case len(parts) >= 9 && allIntegers(parts):
		return "RSA", rsaKeyIdentity(algorithmElement(oidRSAEncryption, []byte{0x05, 0x00}), parts[1], parts[2]), true
	case len(parts) == 6 && allIntegers(parts):
		parameters := encodeDERElement(0x30, parts[1].full, parts[2].full, parts[3].full)
		publicKey := append([]byte{0}, parts[4].full...)
		return "DSA", keyIdentity(algorithmElement(oidDSA, parameters), publicKey), true
	case parts[0].universal(tagInteger) && parts[1].universal(tagOctetString):
		return "EC", sec1Identity(parts, nil), true
	case len(parts) >= 3 && parts[0].universal(tagInteger) && parts[1].universal(tagSequence) && parts[2].universal(tagOctetString):
		return "PKCS8", pkcs8Identity(parts), true
	case len(parts) == 2 && parts[0].universal(tagSequence) && parts[1].universal(tagOctetString):
		return "ENCRYPTED-PKCS8", encryptedPKCS8Facts(parts[0]), true
	}
	return "", facts, false
}

func rsaKeyIdentity(algorithm []byte, modulus, exponent tlv) keyFacts {
	publicKey := append([]byte{0}, encodeDERElement(0x30, modulus.full, exponent.full)...)
	return keyIdentity(algorithm, publicKey)
}

// sec1Identity reads ECPrivateKey (RFC 5915). parameters is the curve a
// PKCS#8 wrapper states; without one the [0] field of the key is used. The
// private value in the second element is not looked at.
func sec1Identity(parts []tlv, parameters []byte) keyFacts {
	var publicKey []byte
	for _, part := range parts[2:] {
		switch {
		case part.is(classContext, 0) && parameters == nil:
			if curve, _, err := readTLV(part.content); err == nil {
				parameters = curve.full
			}
		case part.is(classContext, 1):
			publicKey = bitStringContent(part)
		}
	}
	if parameters == nil {
		// The point alone does not name its curve, so no hash is given.
		facts := keyIdentity(algorithmElement(oidECPublicKey), publicKey)
		facts.spki = nil
		return facts
	}
	return keyIdentity(algorithmElement(oidECPublicKey, parameters), publicKey)
}

// pkcs8Identity reads PrivateKeyInfo (RFC 5208) and OneAsymmetricKey
// (RFC 5958). The private key OCTET STRING is opened only for RSA and EC
// keys, to reach the public numbers they carry.
func pkcs8Identity(parts []tlv) keyFacts {
	algorithm := parts[1].full
	fields, ok := sequenceChildren(parts[1])
	if !ok || len(fields) == 0 {
		return keyFacts{}
	}
	// publicKey [1] IMPLICIT BIT STRING of a version 2 structure.
	var publicKey []byte
	for _, part := range parts[3:] {
		if part.is(classContext, 1) && !part.constructed {
			publicKey = part.content
		}
	}
	oid := elementOID(fields[0])
	if publicKey == nil {
		if inner, _, err := readTLV(parts[2].content); err == nil {
			innerParts, isSequence := sequenceChildren(inner)
			switch {
			case !isSequence:
			case (oid == oidRSAEncryption || oid == oidRSAPSS) && len(innerParts) >= 3 && allIntegers(innerParts[:3]):
				return rsaKeyIdentity(algorithm, innerParts[1], innerParts[2])
			case oid == oidECPublicKey && len(innerParts) >= 2:
				var parameters []byte
				if len(fields) > 1 {
					parameters = fields[1].full
				}
				return sec1Identity(innerParts, parameters)
			}
		}
	}
	return keyIdentity(algorithm, publicKey)
}

const (
	oidPBES2Dotted  = "1.2.840.113549.1.5.13"
	oidPBKDF2Dotted = "1.2.840.113549.1.5.12"
)

// The PRFs of RFC 8018 and the ciphers OpenSSL and the JDK write with PBES2,
// named as cdxgen names them.
var (
	prfNames = map[string]string{
		"1.2.840.113549.2.7": "hmacWithSHA1", "1.2.840.113549.2.8": "hmacWithSHA224",
		"1.2.840.113549.2.9": "hmacWithSHA256", "1.2.840.113549.2.10": "hmacWithSHA384",
		"1.2.840.113549.2.11": "hmacWithSHA512",
	}
	pbes2CipherNames = map[string]string{
		"2.16.840.1.101.3.4.1.2": "aes-128-cbc", "2.16.840.1.101.3.4.1.22": "aes-192-cbc",
		"2.16.840.1.101.3.4.1.42": "aes-256-cbc", "1.2.840.113549.3.7": "des-ede3-cbc",
	}
)

func encryptedKeyFacts() keyFacts {
	encrypted := true
	return keyFacts{encrypted: &encrypted}
}

// identifierParts splits an AlgorithmIdentifier into its OID and parameters.
func identifierParts(element tlv) (string, []tlv) {
	parts, ok := sequenceChildren(element)
	if !ok || len(parts) == 0 {
		return "", nil
	}
	var parameters []tlv
	if len(parts) > 1 {
		parameters, _ = sequenceChildren(parts[1])
	}
	return elementOID(parts[0]), parameters
}

// encryptedPKCS8Facts reads the unencrypted header of an
// EncryptedPrivateKeyInfo. It names the encryption of the file; the algorithm
// of the key inside it is not known. The salt is not read.
func encryptedPKCS8Facts(encryption tlv) keyFacts {
	facts := encryptedKeyFacts()
	oid, schemes := identifierParts(encryption)
	facts.encryptionOID = oid
	if oid != oidPBES2Dotted || len(schemes) < 2 {
		return facts
	}
	kdf, parameters := identifierParts(schemes[0])
	if kdf != oidPBKDF2Dotted {
		return facts
	}
	facts.kdf = "PBKDF2"
	cipher, _ := identifierParts(schemes[1])
	facts.cipher = pbes2CipherNames[cipher]
	facts.prf = "hmacWithSHA1"
	for _, part := range parameters {
		if part.universal(tagSequence) {
			prf, _ := identifierParts(part)
			facts.prf = prfNames[prf]
			break
		}
	}
	if len(parameters) > 1 && parameters[1].universal(tagInteger) {
		if count := bigIntFromContent(parameters[1].content); count.IsInt64() && count.Int64() > 0 {
			facts.iterations = count.Int64()
		}
	}
	return facts
}

// sshReader reads the length-prefixed fields of the SSH wire format (RFC 4251
// section 5). After a length that the data does not hold, every read is empty.
type sshReader struct {
	data   []byte
	failed bool
}

func (r *sshReader) uint32() uint32 {
	if r.failed || len(r.data) < 4 {
		r.failed = true
		return 0
	}
	value := binary.BigEndian.Uint32(r.data)
	r.data = r.data[4:]
	return value
}

func (r *sshReader) field(limit uint32) []byte {
	length := r.uint32()
	if r.failed || length > limit || uint64(length) > uint64(len(r.data)) {
		r.failed = true
		return nil
	}
	value := r.data[:length]
	r.data = r.data[length:]
	return value
}

// sshName keeps a cipher or KDF name only when it has the shape OpenSSH
// writes; a damaged or hostile key can put any bytes there.
func sshName(value []byte) string {
	if len(value) == 0 || len(value) > 64 {
		return "unknown"
	}
	for _, b := range value {
		if b < 0x21 || b > 0x7e {
			return "unknown"
		}
	}
	return string(value)
}

const maxSSHNumber = 64 << 10

// openSSHFacts reads the public part of an openssh-key-v1 container
// (PROTOCOL.key), which is in the clear even when the key is encrypted. The
// reader stops at the end of the first public key blob, before the private
// section.
func openSSHFacts(container []byte) keyFacts {
	if !bytes.HasPrefix(container, []byte(openSSHMagic)) {
		return keyFacts{}
	}
	reader := &sshReader{data: container[len(openSSHMagic):]}
	cipher := reader.field(256)
	kdf := reader.field(64)
	reader.field(1024) // kdfoptions: salt and rounds
	count := reader.uint32()
	var outerFacts keyFacts
	if len(cipher) > 0 {
		encrypted := string(cipher) != "none"
		outerFacts.encrypted = &encrypted
		if encrypted {
			outerFacts.cipher = sshName(cipher)
		}
	}
	if len(kdf) > 0 {
		outerFacts.kdf = sshName(kdf)
	}
	if len(cipher) == 0 || reader.failed || count < 1 || count > 1024 {
		return outerFacts
	}
	facts, ok := sshPublicKey(&sshReader{data: reader.field(1 << 20)})
	if !ok {
		return outerFacts
	}
	facts.encrypted, facts.cipher, facts.kdf = outerFacts.encrypted, outerFacts.cipher, outerFacts.kdf
	return facts
}

var sshCurveOIDs = map[string]string{
	"ecdsa-sha2-nistp256": "1.2.840.10045.3.1.7",
	"ecdsa-sha2-nistp384": "1.3.132.0.34",
	"ecdsa-sha2-nistp521": "1.3.132.0.35",
}

// sshPublicKey reads one public key blob (RFC 4253 section 6.6, RFC 5656
// section 3.1, RFC 8709). An mpint has the content of a DER INTEGER. The FIDO
// key types are not mapped, as cdxgen does not map them.
func sshPublicKey(reader *sshReader) (keyFacts, bool) {
	keyType := string(reader.field(64))
	number := func() []byte { return encodeDERElement(0x02, reader.field(maxSSHNumber)) }
	switch keyType {
	case "ssh-rsa":
		exponent, modulus := number(), number()
		var publicKey []byte
		if !reader.failed {
			publicKey = append([]byte{0}, encodeDERElement(0x30, modulus, exponent)...)
		}
		facts := keyIdentity(algorithmElement(oidRSAEncryption, []byte{0x05, 0x00}), publicKey)
		return facts, true
	case "ssh-dss":
		p, q, g, y := number(), number(), number(), number()
		var publicKey []byte
		if !reader.failed {
			publicKey = append([]byte{0}, y...)
		}
		return keyIdentity(algorithmElement(oidDSA, encodeDERElement(0x30, p, q, g)), publicKey), true
	case "ssh-ed25519":
		var publicKey []byte
		if key := reader.field(32); len(key) == 32 {
			publicKey = append([]byte{0}, key...)
		}
		return keyIdentity(algorithmElement(oidEd25519), publicKey), true
	}
	oid, known := sshCurveOIDs[keyType]
	if !known {
		return keyFacts{}, false
	}
	reader.field(64) // the curve name again
	var publicKey []byte
	if point := reader.field(256); len(point) > 0 {
		publicKey = append([]byte{0}, point...)
	}
	return keyIdentity(algorithmElement(oidECPublicKey, encodeOID(oid)), publicKey), true
}

// decodePrivatePEMBody decodes the body of a private key block by the rules of
// strictPEMBody without making a string of it, so that every copy can be
// cleared.
func decodePrivatePEMBody(text []byte) ([]byte, bool) {
	newline := bytes.IndexByte(text, '\n')
	end := bytes.LastIndex(text, []byte("-----END "))
	if newline < 0 || end < newline {
		return nil, false
	}
	body := text[newline+1 : end]
	for len(body) > 0 {
		line, rest, _ := bytes.Cut(body, []byte("\n"))
		if !bytes.Contains(line, []byte(":")) && len(bytes.TrimSpace(line)) > 0 {
			break
		}
		body = rest
	}
	joined := make([]byte, 0, len(body))
	defer func() { clear(joined) }()
	for _, b := range body {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			joined = append(joined, b)
		}
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(joined)))
	length, err := base64.StdEncoding.Decode(decoded, joined)
	if err != nil || length == 0 {
		clear(decoded)
		return nil, false
	}
	return decoded[:length], true
}

// legacyCipher names the DEK-Info cipher of an encrypted OpenSSL key block.
func legacyCipher(text []byte) string {
	_, rest, found := bytes.Cut(text, []byte("DEK-Info: "))
	if !found {
		return ""
	}
	name, _, found := bytes.Cut(rest[:min(len(rest), 32)], []byte(","))
	switch lower := strings.ToLower(string(name)); {
	case !found:
		return ""
	case lower == "aes-128-cbc", lower == "aes-192-cbc", lower == "aes-256-cbc", lower == "des-ede3-cbc", lower == "des-cbc":
		return lower
	}
	return ""
}

// pemPrivateKey reads one private key block and then clears it. format is the
// name privateKeyPEMFormat gave the block.
func pemPrivateKey(block pemBlock, format string) privateKeyMaterial {
	defer clear(block.text)
	key := privateKeyMaterial{format: format}
	switch format {
	case "ENCRYPTED-RSA", "ENCRYPTED-EC", "ENCRYPTED-DSA":
		key.facts = encryptedKeyFacts()
		key.facts.cipher = legacyCipher(block.text)
		return key
	case "ENCRYPTED-PKCS8":
		key.facts = encryptedKeyFacts()
	}
	decoded, ok := decodePrivatePEMBody(block.text)
	if !ok {
		return key
	}
	defer clear(decoded)
	if format == "OPENSSH" {
		key.facts = openSSHFacts(decoded)
	} else if _, facts, ok := derPrivateKey(decoded); ok {
		key.facts = facts
	}
	return key
}

// binaryPrivateKey reads a file that is one private key: an OpenSSH container
// or a DER key. The file's bytes are cleared once it is read.
func binaryPrivateKey(data []byte) (privateKeyMaterial, bool) {
	if bytes.HasPrefix(data, []byte(openSSHMagic)) {
		defer clear(data)
		return privateKeyMaterial{format: "OPENSSH", facts: openSSHFacts(data)}, true
	}
	if len(data) == 0 || data[0] != 0x30 {
		return privateKeyMaterial{}, false
	}
	format, facts, ok := derPrivateKey(data)
	if ok {
		clear(data)
	}
	return privateKeyMaterial{format: format, facts: facts}, ok
}
