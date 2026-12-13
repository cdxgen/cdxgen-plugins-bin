package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"hash"
	"math/big"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/trustinspector/internal/rc2"
)

// A PKCS#12 (RFC 7292) reader that lists every certificate in the store.
//
// software.sslmate.com/src/go-pkcs12's DecodeTrustStore, which this replaces,
// fails the whole store when one certificate bag does not parse, when a bag
// lacks the Java trust attribute, when the store holds any key bag, or when
// the authenticated safe has more than one ContentInfo. A Spring Boot
// server.p12 (a private key and its chain) gave nothing. This reader:
//
//   - verifies the MAC (or accepts a store with none), trying the public JDK
//     default password "changeit", then the empty password, then the extra
//     passwords the caller configured through CDXGEN_KEYSTORE_PASSWORDS
//     (keystorePasswordsEnv); the configured values are never logged;
//   - walks every ContentInfo of the authenticated safe, decrypting
//     encryptedData safes (PBES2 with PBKDF2 and AES-CBC or DES-EDE3-CBC, and
//     the PKCS#12 PBE schemes with 3DES and RC2);
//   - reads every x509Certificate certBag through the same entry reader as any
//     other certificate, so a refused certificate is still listed;
//   - counts key bags and shrouded key bags WITHOUT decrypting or decoding
//     them, pairs each with the certificate carrying the same localKeyId
//     attribute (RFC 2985), and counts secret-key bags with the algorithm
//     their value names (the key bytes themselves are zeroed after that);
//   - ignores the other bag types.
//
// The iteration bounds (maxPKCS12Iterations, pkcs12IterationBudget) apply to
// every derivation it runs.

const (
	maxPKCS12Safes = 64
	maxPKCS12Bags  = 20000
	// maxSecretKeyDecrypts bounds the secret-key bags decrypted per store,
	// since each one costs its own key derivation.
	maxSecretKeyDecrypts = 16
	// maxFriendlyNameRunes bounds a recorded friendlyName.
	maxFriendlyNameRunes = 128
	maxSafeContentsDepth = 2
)

var (
	oidBagKey            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidBagShroudedKey    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidBagCert           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidBagSecretKey      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 5}
	oidBagSafeContents   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 6}
	oidCertTypeX509      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidAttrFriendlyName  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidAttrLocalKeyID    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidPBE3KeyTripleDES  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBE2KeyTripleDES  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 4}
	oidPBERC2128         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 5}
	oidPBERC240          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
	oidAES128CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDESEDE3CBC        = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidDigestSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidDigestSHA224      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
	oidDigestSHA256      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDigestSHA384      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidDigestSHA512      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidHMACSHA1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA224        = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}
	oidHMACSHA256        = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384        = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512        = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	errPKCS12Unsupported = errors.New("pkcs12: unsupported algorithm")
	errPKCS12Decrypt     = errors.New("pkcs12: decryption failed")
)

// pkcs12Store is what readPKCS12Store found.
type pkcs12Store struct {
	certs       []certEntry
	privateKeys int
	// secretKeys counts the secret-key bags, with the algorithm and size of
	// the secret keys when every readable one carries the same algorithm.
	secretKeys         int
	secretKeyAlgorithm string
	secretKeySize      int
	// keyPairings pairs private-key entries with their certificates (see
	// keystoreKeyPair).
	keyPairings []keystoreKeyPair
	// keyBags and secretKeyAlgos are walk bookkeeping, resolved by
	// resolvePairings and resolveSecretKeys once every safe has been read.
	keyBags        []bagAttrs
	secretKeyAlgos map[secretKeyInfo]struct{}
	// certAttrs carries the attributes of each certificate bag, aligned with
	// certs (empty for a bag that carried none).
	certAttrs []bagAttrs
	// complete is false when a safe could not be decrypted or read, or a
	// certificate entry could not be read at all.
	complete bool
	// err is errPKCS12TooCostly or errPKCS12Password when nothing was read.
	err error
}

// keystorePasswordsEnv is the environment variable cdxgen fills with extra
// keystore passwords for stores that were not written with the JDK default.
// It holds a comma-separated list; whitespace around an item is trimmed and
// empty items are skipped. The values are tried only against the store being
// read, and never appear in any report, warning or error: the report speaks
// of "a configured password" without values.
const keystorePasswordsEnv = "CDXGEN_KEYSTORE_PASSWORDS"

// extraKeystorePasswords reads keystorePasswordsEnv. A password comes with
// both encodings the reader needs: the UTF-8 text for PBES2 and PBMAC1, and
// the BMPString for the PKCS#12 schemes.
func extraKeystorePasswords() []pkcs12Password {
	var passwords []pkcs12Password
	for _, item := range strings.Split(os.Getenv(keystorePasswordsEnv), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		passwords = append(passwords, pkcs12Password{text: item, bmp: bmpPassword(item)})
	}
	return passwords
}

// pkcs12Password is one password to try. The PKCS#12 key derivation takes the
// password as a BMPString with a terminator (RFC 7292 appendix B.1); PBES2 and
// PBMAC1 take its UTF-8 text (RFC 8018 section 3). The empty password is
// tried both as the two terminator octets and as no octets at all, as
// OpenSSL does.
type pkcs12Password struct {
	text string
	bmp  []byte
}

// pkcs12Passwords lists the passwords one store is tried with: the public JDK
// default, the empty password in its two encodings, and then the extra
// passwords the caller configured through keystorePasswordsEnv, in order.
func pkcs12Passwords() []pkcs12Password {
	return append([]pkcs12Password{
		{text: "changeit", bmp: bmpPassword("changeit")},
		{text: "", bmp: []byte{0, 0}},
		{text: "", bmp: nil},
	}, extraKeystorePasswords()...)
}

func bmpPassword(text string) []byte {
	units := utf16.Encode([]rune(text))
	encoded := make([]byte, 0, len(units)*2+2)
	for _, unit := range units {
		encoded = append(encoded, byte(unit>>8), byte(unit))
	}
	return append(encoded, 0, 0)
}

// chargeIterations spends key-derivation work from the scan's budget. The
// iteration count of one derivation is checked against the same limit for
// every scheme; the budget is charged for every output block, because a
// derivation that needs several blocks (PBKDF2 for a key longer than the hash,
// the PKCS#12 KDF for a key plus an IV) runs the whole iteration count once per
// block.
func chargeIterations(iterations, blocks int) error {
	if iterations < 0 || iterations > maxPKCS12Iterations {
		return errPKCS12TooCostly
	}
	cost := int64(iterations) * int64(max(blocks, 1))
	if pkcs12IterationBudget < cost {
		return errPKCS12TooCostly
	}
	pkcs12IterationBudget -= cost
	return nil
}

// derivedBlocks is the number of hash-sized output blocks a derivation of
// size bytes needs.
func derivedBlocks(size, hashSize int) int {
	return (size + hashSize - 1) / hashSize
}

// readPKCS12Store reads a PKCS#12 store with the public JDK default password,
// the empty password, and then each password configured through
// CDXGEN_KEYSTORE_PASSWORDS, unless its declared key-derivation work is over
// the limit or the scan's budget is spent.
func readPKCS12Store(data []byte, declared pkcs12Cost) pkcs12Store {
	if declared.err != nil {
		return pkcs12Store{err: declared.err}
	}
	if declared.maxIterations > maxPKCS12Iterations {
		return pkcs12Store{err: errPKCS12TooCostly}
	}
	var pfx struct {
		Version  int
		AuthSafe pfxContentInfo
		MacData  asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(data, &pfx); err != nil {
		return pkcs12Store{err: errPKCS12Unreadable}
	}
	var authSafe []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &authSafe); err != nil {
		return pkcs12Store{err: errPKCS12Unreadable}
	}
	var safes []pfxContentInfo
	if _, err := asn1.Unmarshal(authSafe, &safes); err != nil {
		return pkcs12Store{err: errPKCS12Unreadable}
	}
	if len(safes) > maxPKCS12Safes {
		return pkcs12Store{err: errPKCS12TooManySafes}
	}
	hasMAC := len(pfx.MacData.FullBytes) > 0
	for _, password := range pkcs12Passwords() {
		if hasMAC {
			verified, err := verifyPKCS12MAC(pfx.MacData.FullBytes, authSafe, password)
			if err != nil {
				return pkcs12Store{err: err}
			}
			if !verified {
				continue
			}
		}
		store, wrongPassword := readPKCS12Safes(safes, password, hasMAC)
		if wrongPassword {
			continue
		}
		return store
	}
	return pkcs12Store{err: errPKCS12Password}
}

// readPKCS12Safes walks the safes with one password. Without a MAC a wrong
// password shows as a decryption or parse failure, and wrongPassword asks the
// caller to try the next one; with a verified MAC the password is right and a
// failure means the safe cannot be read.
func readPKCS12Safes(safes []pfxContentInfo, password pkcs12Password, macVerified bool) (store pkcs12Store, wrongPassword bool) {
	store.complete = true
	store.secretKeyAlgos = make(map[secretKeyInfo]struct{})
	bags := 0
	for _, safe := range safes {
		var contents []byte
		switch {
		case safe.ContentType.Equal(oidPKCS7Data):
			if _, err := asn1.Unmarshal(safe.Content.Bytes, &contents); err != nil {
				store.complete = false
				continue
			}
		case safe.ContentType.Equal(oidPKCS7Encrypted):
			plain, err := decryptEncryptedData(safe.Content.Bytes, password)
			if errors.Is(err, errPKCS12TooCostly) {
				store.complete, store.err = false, err
				return store, false
			}
			if err != nil {
				if !macVerified && !errors.Is(err, errPKCS12Unsupported) {
					return store, true
				}
				store.complete = false
				continue
			}
			contents = plain
		default:
			store.complete = false
			continue
		}
		if err := readSafeContents(contents, &store, &bags, 0, password, macVerified); err != nil {
			if !macVerified && errors.Is(err, errPKCS12Decrypt) {
				return store, true
			}
			store.complete = false
		}
	}
	store.resolvePairings()
	store.resolveSecretKeys()
	return store, false
}

// bagAttrs is what the attributes of a SafeBag tell the reader: the local key
// identifier that ties a key to its certificate (RFC 2985
// pkcs-9-at-localKeyID) and the friendly name, the alias a tool shows for the
// entry. An attribute whose value cannot be decoded leaves its field empty.
type bagAttrs struct {
	localKeyID   []byte
	friendlyName string
}

// readBagAttrs reads the SET OF PKCS#9Attribute of a SafeBag. Unknown
// attribute types are skipped; an attribute set that does not decode leaves
// both fields empty.
func readBagAttrs(raw asn1.RawValue) bagAttrs {
	var attrs bagAttrs
	if len(raw.FullBytes) == 0 {
		return attrs
	}
	// Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
	var list []struct {
		Type   asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	if _, err := asn1.UnmarshalWithParams(raw.FullBytes, &list, "set"); err != nil {
		return attrs
	}
	for _, attribute := range list {
		for _, value := range attribute.Values {
			switch {
			case attribute.Type.Equal(oidAttrLocalKeyID) && value.Tag == asn1.TagOctetString && len(attrs.localKeyID) == 0:
				attrs.localKeyID = append([]byte{}, value.Bytes...)
			case attribute.Type.Equal(oidAttrFriendlyName) && value.Tag == tagBMPString && attrs.friendlyName == "":
				attrs.friendlyName = bmpString(value.Bytes)
			}
		}
	}
	return attrs
}

// bmpString decodes a BMPString (ASN.1 universal tag 30): UCS-2 big-endian,
// without the terminator RFC 7292 appendix B.1 keeps inside the PKCS#12
// password encoding only. Lone surrogates decode to U+FFFD, like Go's UTF-16
// decoder always does.
func bmpString(content []byte) string {
	if len(content)%2 != 0 {
		content = content[:len(content)-1]
	}
	units := make([]uint16, 0, len(content)/2)
	for i := 0; i+1 < len(content); i += 2 {
		units = append(units, uint16(content[i])<<8|uint16(content[i+1]))
	}
	decoded := []rune(string(utf16.Decode(units)))
	if len(decoded) > maxFriendlyNameRunes {
		decoded = decoded[:maxFriendlyNameRunes]
	}
	return string(decoded)
}

// readSafeContents reads SafeContents ::= SEQUENCE OF SafeBag. macVerified
// says whether the store's MAC verified with this password; without a MAC, a
// decryption failure (of a safe or of a secret-key bag's shrouded value) is
// how a wrong password shows, and readSafeContents hands errPKCS12Decrypt
// back so the caller tries the next one.
func readSafeContents(contents []byte, store *pkcs12Store, bags *int, depth int, password pkcs12Password, macVerified bool) error {
	var sequence asn1.RawValue
	if rest, err := asn1.Unmarshal(contents, &sequence); err != nil || len(rest) != 0 || sequence.Tag != asn1.TagSequence || sequence.Class != asn1.ClassUniversal {
		return errPKCS12Decrypt
	}
	remaining := sequence.Bytes
	for len(remaining) > 0 {
		*bags++
		if *bags > maxPKCS12Bags {
			store.complete = false
			return nil
		}
		var element asn1.RawValue
		var err error
		if remaining, err = asn1.Unmarshal(remaining, &element); err != nil {
			store.complete = false
			return nil
		}
		var bag struct {
			ID         asn1.ObjectIdentifier
			Value      asn1.RawValue `asn1:"tag:0,explicit"`
			Attributes asn1.RawValue `asn1:"set,optional"`
		}
		if _, err := asn1.Unmarshal(element.FullBytes, &bag); err != nil {
			store.complete = false
			continue
		}
		switch {
		case bag.ID.Equal(oidBagKey), bag.ID.Equal(oidBagShroudedKey):
			// Counted, never decrypted or decoded. The attributes are read so
			// the entry can be paired with its certificate by localKeyId.
			attrs := readBagAttrs(bag.Attributes)
			store.keyBags = append(store.keyBags, attrs)
			store.privateKeys++
		case bag.ID.Equal(oidBagCert):
			readCertBag(bag.Value, readBagAttrs(bag.Attributes), store)
		case bag.ID.Equal(oidBagSecretKey):
			// Counted. The bag's value names the secret key's algorithm when
			// the password opens it; the key bytes are zeroed once the algorithm is read. A
			// value the password does not open, or whose cost is over the
			// limit, still counts the entry.
			store.secretKeys++
			if store.secretKeys > maxSecretKeyDecrypts {
				// Counted only: a store with many secret keys does not get
				// to spend the scan's iteration budget on each of them.
				continue
			}
			info, err := readSecretBagInfo(bag.Value, password)
			if errors.Is(err, errPKCS12TooCostly) {
				store.complete, store.err = false, err
				return err
			}
			if err != nil {
				store.complete = false
				if !macVerified && errors.Is(err, errPKCS12Decrypt) {
					return err
				}
				continue
			}
			if info.algorithm != "" {
				store.secretKeyAlgos[info] = struct{}{}
			}
		case bag.ID.Equal(oidBagSafeContents):
			if depth < maxSafeContentsDepth {
				if err := readSafeContents(bag.Value.Bytes, store, bags, depth+1, password, macVerified); err != nil {
					store.complete = false
				}
			} else {
				store.complete = false
			}
		}
	}
	return nil
}

// secretKeyInfo is the algorithm and size one secret-key bag gave up.
type secretKeyInfo struct {
	algorithm string
	size      int
}

// resolvePairings pairs every key bag with the certificate carrying the same
// localKeyId, in bag order: the first certificate bag with that identifier
// wins, and a row with no match keeps only its localKeyId and alias.
func (s *pkcs12Store) resolvePairings() {
	certByLocalKeyID := make(map[string]certEntry, len(s.certs))
	for index, entry := range s.certs {
		attrs := s.certAttrs[index]
		if attrs.localKeyID == nil {
			continue
		}
		id := hex.EncodeToString(attrs.localKeyID)
		if _, seen := certByLocalKeyID[id]; !seen {
			certByLocalKeyID[id] = entry
		}
	}
	for _, attrs := range s.keyBags {
		pair := keystoreKeyPair{}
		if attrs.friendlyName != "" {
			pair.Alias = attrs.friendlyName
		}
		if len(attrs.localKeyID) > 0 {
			pair.LocalKeyID = hex.EncodeToString(attrs.localKeyID)
			if cert, ok := certByLocalKeyID[pair.LocalKeyID]; ok {
				pair.CertSHA256 = cert.sha256
			}
		}
		s.keyPairings = append(s.keyPairings, pair)
	}
}

// resolveSecretKeys fills secretKeyAlgorithm and secretKeySize when exactly
// one algorithm describes every readable secret key of the store; keys whose
// value the password did not open stay counted without narrowing the name.
func (s *pkcs12Store) resolveSecretKeys() {
	if len(s.secretKeyAlgos) != 1 {
		return
	}
	for info := range s.secretKeyAlgos {
		s.secretKeyAlgorithm, s.secretKeySize = info.algorithm, info.size
	}
}

// readSecretBagInfo reads the algorithm and size of a SecretBag value without
// keeping any key byte. The bag value is a SecretBag ::= SEQUENCE { typeId,
// secretValue [0] EXPLICIT }: Java's keytool writes the secret key shrouded
// (typeId pkcs8ShroudedKeyBag, the value an EncryptedPrivateKeyInfo), older
// writers leave it as a plain PrivateKeyInfo. Only the PrivateKeyInfo's
// algorithm identifier is read. The error is errPKCS12TooCostly when the
// value's decryption is over the limit, errPKCS12Decrypt when the password
// does not open the value (or the value is damaged), and nil when the
// algorithm was read or the value names none this table knows.
func readSecretBagInfo(value asn1.RawValue, password pkcs12Password) (secretKeyInfo, error) {
	var secretBag struct {
		TypeID      asn1.ObjectIdentifier
		SecretValue asn1.RawValue `asn1:"tag:0,explicit"`
	}
	if _, err := asn1.Unmarshal(value.Bytes, &secretBag); err != nil {
		return secretKeyInfo{}, errPKCS12Decrypt
	}
	var der []byte
	// secretValue [0] EXPLICIT holds an OCTET STRING.
	if _, err := asn1.Unmarshal(secretBag.SecretValue.Bytes, &der); err != nil || len(der) == 0 {
		return secretKeyInfo{}, errPKCS12Decrypt
	}
	if secretBag.TypeID.Equal(oidBagShroudedKey) {
		var encrypted struct {
			Algorithm pkix.AlgorithmIdentifier
			Data      []byte
		}
		if _, err := asn1.Unmarshal(der, &encrypted); err != nil || len(encrypted.Data) == 0 {
			return secretKeyInfo{}, errPKCS12Decrypt
		}
		plain, err := decryptPBE(encrypted.Algorithm, encrypted.Data, password)
		if err != nil {
			return secretKeyInfo{}, err
		}
		der = plain
	}
	var privateKeyInfo struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &privateKeyInfo); err != nil {
		return secretKeyInfo{}, errPKCS12Decrypt
	}
	algorithm, size := secretKeyAlgorithmName(privateKeyInfo.Algorithm.Algorithm, len(privateKeyInfo.PrivateKey))
	clear(privateKeyInfo.PrivateKey)
	clear(der)
	return secretKeyInfo{algorithm: algorithm, size: size}, nil
}

// hmacAlgorithms maps the HMAC identifiers of RFC 8018 appendix B.1.2 (the
// digestAlgorithm arc 1.2.840.113549.2) to the names Java's keytool uses.
var hmacAlgorithms = map[string]struct {
	name string
	bits int
}{
	"1.2.840.113549.2.7":  {"HmacSHA1", 160},
	"1.2.840.113549.2.8":  {"HmacSHA224", 224},
	"1.2.840.113549.2.9":  {"HmacSHA256", 256},
	"1.2.840.113549.2.10": {"HmacSHA384", 384},
	"1.2.840.113549.2.11": {"HmacSHA512", 512},
}

// secretKeyAlgorithmName names a secret key algorithm from its PrivateKeyInfo
// OID, with the key size in bits when it is derivable. Most OIDs fix the size
// themselves (an AES OID names the key size, a three-key DESede key is 168
// bits); keytool writes plain AES keys under the generic aes OID with no
// parameters, where only the length of the encoded key tells it, and RC2 keys
// are variable, so their encoded length is their size. An OID this table does
// not know stays dotted, with no size claimed.
func secretKeyAlgorithmName(oid asn1.ObjectIdentifier, keyBytes int) (string, int) {
	switch {
	case oid.Equal(oidAES128CBC):
		return "AES", 128
	case oid.Equal(oidAES192CBC):
		return "AES", 192
	case oid.Equal(oidAES256CBC):
		return "AES", 256
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1}):
		return "AES", keyBytes * 8
	case oid.Equal(oidDESEDE3CBC), oid.Equal(asn1.ObjectIdentifier{1, 3, 14, 3, 2, 17}):
		return "DESede", 168
	case oid.Equal(asn1.ObjectIdentifier{1, 3, 14, 3, 2, 7}):
		return "DES", 56
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}):
		return "RC2", keyBytes * 8
	default:
		if name, ok := hmacAlgorithms[oid.String()]; ok {
			return name.name, name.bits
		}
		return oid.String(), 0
	}
}

// readCertBag reads CertBag ::= SEQUENCE { certId, certValue [0] EXPLICIT }.
// Only x509Certificate is a certificate entry; an sdsiCertificate is ignored.
// The bag's attributes (its localKeyId, when it carries one) are kept aligned
// with the entry so key bags can find the certificate that belongs to them.
func readCertBag(value asn1.RawValue, attrs bagAttrs, store *pkcs12Store) {
	var certBag struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"tag:0,explicit"`
	}
	var der []byte
	if _, err := asn1.Unmarshal(value.Bytes, &certBag); err != nil {
		store.certs = append(store.certs, unreadableEntry(value.FullBytes))
		store.certAttrs = append(store.certAttrs, attrs)
		store.complete = false
		return
	}
	if !certBag.ID.Equal(oidCertTypeX509) {
		return
	}
	if _, err := asn1.Unmarshal(certBag.Value.Bytes, &der); err != nil {
		store.certs = append(store.certs, unreadableEntry(value.FullBytes))
		store.certAttrs = append(store.certAttrs, attrs)
		store.complete = false
		return
	}
	entry, _ := newCertEntry(der, der, true)
	if entry.unreadable {
		store.complete = false
	}
	store.certs = append(store.certs, entry)
	store.certAttrs = append(store.certAttrs, attrs)
}

type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

// verifyPKCS12MAC checks the store's MAC with one password (RFC 7292 section
// 4 and appendix B.4, or PBMAC1 of RFC 9579). The error is only a cost
// error; a wrong password is (false, nil).
func verifyPKCS12MAC(macBytes, message []byte, password pkcs12Password) (bool, error) {
	var mac struct {
		Mac        digestInfo
		MacSalt    []byte
		Iterations int `asn1:"optional,default:1"`
	}
	if _, err := asn1.Unmarshal(macBytes, &mac); err != nil {
		return false, nil
	}
	algorithm := mac.Mac.Algorithm.Algorithm
	if algorithm.Equal(oidPBMAC1) {
		return verifyPBMAC1(mac.Mac, message, password)
	}
	var newHash func() hash.Hash
	var u, v int
	switch {
	case algorithm.Equal(oidDigestSHA1):
		newHash, u, v = sha1.New, 20, 64
	case algorithm.Equal(oidDigestSHA224):
		newHash, u, v = sha256.New224, 28, 64
	case algorithm.Equal(oidDigestSHA256):
		newHash, u, v = sha256.New, 32, 64
	case algorithm.Equal(oidDigestSHA384):
		newHash, u, v = sha512.New384, 48, 128
	case algorithm.Equal(oidDigestSHA512):
		newHash, u, v = sha512.New, 64, 128
	default:
		return false, nil
	}
	if err := chargeIterations(mac.Iterations, 1); err != nil {
		return false, err
	}
	key := pkcs12KDF(newHash, u, v, mac.MacSalt, password.bmp, mac.Iterations, 3, u)
	digest := hmac.New(newHash, key)
	digest.Write(message)
	return hmac.Equal(digest.Sum(nil), mac.Mac.Digest), nil
}

func verifyPBMAC1(mac digestInfo, message []byte, password pkcs12Password) (bool, error) {
	var parameters struct {
		KeyDerivation pkix.AlgorithmIdentifier
		MessageAuth   pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(mac.Algorithm.Parameters.FullBytes, &parameters); err != nil {
		return false, nil
	}
	derivation, ok := readPBKDF2(parameters.KeyDerivation)
	if !ok || derivation.keyLength < 20 || derivation.keyLength > 64 {
		return false, nil
	}
	var macHash func() hash.Hash
	switch {
	case parameters.MessageAuth.Algorithm.Equal(oidHMACSHA1):
		macHash = sha1.New
	case parameters.MessageAuth.Algorithm.Equal(oidHMACSHA256):
		macHash = sha256.New
	case parameters.MessageAuth.Algorithm.Equal(oidHMACSHA384):
		macHash = sha512.New384
	case parameters.MessageAuth.Algorithm.Equal(oidHMACSHA512):
		macHash = sha512.New
	default:
		return false, nil
	}
	if err := chargeIterations(derivation.iterations, derivedBlocks(derivation.keyLength, derivation.prf().Size())); err != nil {
		return false, err
	}
	key, err := pbkdf2.Key(derivation.prf, password.text, derivation.salt, derivation.iterations, derivation.keyLength)
	if err != nil {
		return false, nil
	}
	digest := hmac.New(macHash, key)
	digest.Write(message)
	return hmac.Equal(digest.Sum(nil), mac.Digest), nil
}

// pbkdf2Parameters are PBKDF2-params (RFC 8018 appendix A.2) with the PRF
// resolved to a hash.
type pbkdf2Parameters struct {
	salt       []byte
	iterations int
	keyLength  int
	prf        func() hash.Hash
}

func readPBKDF2(kdf pkix.AlgorithmIdentifier) (pbkdf2Parameters, bool) {
	if !kdf.Algorithm.Equal(oidPBKDF2) {
		return pbkdf2Parameters{}, false
	}
	var params struct {
		Salt       asn1.RawValue
		Iterations int
		KeyLength  int `asn1:"optional"`
		// RFC 8018 appendix A.2: prf DEFAULT algid-hmacWithSHA1, which DER
		// leaves out (keytool writes PBEWithHmacSHA1AndAES_256 this way).
		PRF pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &params); err != nil || params.Salt.Tag != asn1.TagOctetString || params.Iterations < 1 {
		return pbkdf2Parameters{}, false
	}
	result := pbkdf2Parameters{salt: params.Salt.Bytes, iterations: params.Iterations, keyLength: params.KeyLength}
	switch {
	case len(params.PRF.Algorithm) == 0, params.PRF.Algorithm.Equal(oidHMACSHA1):
		result.prf = sha1.New
	case params.PRF.Algorithm.Equal(oidHMACSHA224):
		result.prf = sha256.New224
	case params.PRF.Algorithm.Equal(oidHMACSHA256):
		result.prf = sha256.New
	case params.PRF.Algorithm.Equal(oidHMACSHA384):
		result.prf = sha512.New384
	case params.PRF.Algorithm.Equal(oidHMACSHA512):
		result.prf = sha512.New
	default:
		return pbkdf2Parameters{}, false
	}
	return result, true
}

// decryptEncryptedData decrypts a PKCS#7 EncryptedData (RFC 5652 section 8)
// holding a SafeContents.
func decryptEncryptedData(content []byte, password pkcs12Password) ([]byte, error) {
	var encrypted struct {
		Version int
		Info    struct {
			Type      asn1.ObjectIdentifier
			Algorithm pkix.AlgorithmIdentifier
			Data      asn1.RawValue `asn1:"tag:0,optional"`
		}
	}
	if _, err := asn1.Unmarshal(content, &encrypted); err != nil || len(encrypted.Info.Data.Bytes) == 0 {
		return nil, errPKCS12Decrypt
	}
	return decryptPBE(encrypted.Info.Algorithm, encrypted.Info.Data.Bytes, password)
}

// decryptPBE decrypts with a password-based scheme: PBES2 (PBKDF2 with AES-CBC
// or DES-EDE3-CBC) or one of the PKCS#12 PBE schemes of RFC 7292 appendix C
// (3DES and RC2 with a SHA-1 key derivation).
func decryptPBE(algorithm pkix.AlgorithmIdentifier, data []byte, password pkcs12Password) ([]byte, error) {
	var block cipher.Block
	var iv []byte
	var err error
	switch {
	case algorithm.Algorithm.Equal(oidPBES2):
		block, iv, err = pbes2Cipher(algorithm, password)
	case algorithm.Algorithm.Equal(oidPBE3KeyTripleDES), algorithm.Algorithm.Equal(oidPBE2KeyTripleDES),
		algorithm.Algorithm.Equal(oidPBERC2128), algorithm.Algorithm.Equal(oidPBERC240):
		block, iv, err = pkcs12PBECipher(algorithm, password)
	default:
		return nil, errPKCS12Unsupported
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data)%block.BlockSize() != 0 || len(iv) != block.BlockSize() {
		return nil, errPKCS12Decrypt
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > block.BlockSize() || padding > len(plain) || !bytes.Equal(plain[len(plain)-padding:], bytes.Repeat([]byte{byte(padding)}, padding)) {
		return nil, errPKCS12Decrypt
	}
	return plain[:len(plain)-padding], nil
}

func pbes2Cipher(algorithm pkix.AlgorithmIdentifier, password pkcs12Password) (cipher.Block, []byte, error) {
	var params struct {
		KeyDerivation    pkix.AlgorithmIdentifier
		EncryptionScheme pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, nil, errPKCS12Decrypt
	}
	derivation, ok := readPBKDF2(params.KeyDerivation)
	if !ok {
		return nil, nil, errPKCS12Unsupported
	}
	var keyLength int
	var newBlock func(key []byte) (cipher.Block, error)
	scheme := params.EncryptionScheme.Algorithm
	switch {
	case scheme.Equal(oidAES128CBC):
		keyLength, newBlock = 16, aes.NewCipher
	case scheme.Equal(oidAES192CBC):
		keyLength, newBlock = 24, aes.NewCipher
	case scheme.Equal(oidAES256CBC):
		keyLength, newBlock = 32, aes.NewCipher
	case scheme.Equal(oidDESEDE3CBC):
		keyLength, newBlock = 24, des.NewTripleDESCipher
	default:
		return nil, nil, errPKCS12Unsupported
	}
	var iv []byte
	if _, err := asn1.Unmarshal(params.EncryptionScheme.Parameters.FullBytes, &iv); err != nil {
		return nil, nil, errPKCS12Decrypt
	}
	if derivation.keyLength != 0 && derivation.keyLength != keyLength {
		return nil, nil, errPKCS12Decrypt
	}
	if err := chargeIterations(derivation.iterations, derivedBlocks(keyLength, derivation.prf().Size())); err != nil {
		return nil, nil, err
	}
	key, err := pbkdf2.Key(derivation.prf, password.text, derivation.salt, derivation.iterations, keyLength)
	if err != nil {
		return nil, nil, errPKCS12Decrypt
	}
	block, err := newBlock(key)
	if err != nil {
		return nil, nil, errPKCS12Decrypt
	}
	return block, iv, nil
}

func pkcs12PBECipher(algorithm pkix.AlgorithmIdentifier, password pkcs12Password) (cipher.Block, []byte, error) {
	var params struct {
		Salt       []byte
		Iterations int
	}
	if _, err := asn1.Unmarshal(algorithm.Parameters.FullBytes, &params); err != nil || params.Iterations < 1 {
		return nil, nil, errPKCS12Decrypt
	}
	keyLength := 24
	switch {
	case algorithm.Algorithm.Equal(oidPBE2KeyTripleDES):
		keyLength = 16
	case algorithm.Algorithm.Equal(oidPBERC2128):
		keyLength = 16
	case algorithm.Algorithm.Equal(oidPBERC240):
		keyLength = 5
	}
	// The key takes ceil(keyLength/20) blocks of the SHA-1 chain and the IV one.
	if err := chargeIterations(params.Iterations, derivedBlocks(keyLength, 20)+derivedBlocks(8, 20)); err != nil {
		return nil, nil, err
	}
	key := pkcs12KDF(sha1.New, 20, 64, params.Salt, password.bmp, params.Iterations, 1, keyLength)
	iv := pkcs12KDF(sha1.New, 20, 64, params.Salt, password.bmp, params.Iterations, 2, 8)
	var block cipher.Block
	var err error
	switch {
	case algorithm.Algorithm.Equal(oidPBE3KeyTripleDES):
		block, err = des.NewTripleDESCipher(key)
	case algorithm.Algorithm.Equal(oidPBE2KeyTripleDES):
		// Two-key 3DES: K1 K2 K1.
		block, err = des.NewTripleDESCipher(append(append([]byte{}, key...), key[:8]...))
	default:
		block, err = rc2.New(key, len(key)*8)
	}
	if err != nil {
		return nil, nil, errPKCS12Decrypt
	}
	return block, iv, nil
}

// pkcs12KDF is the key derivation of RFC 7292 appendix B.2, with id 1 for a
// key, 2 for an IV and 3 for a MAC key. u and v are the hash's output and
// block sizes in bytes.
func pkcs12KDF(newHash func() hash.Hash, u, v int, salt, password []byte, iterations int, id byte, size int) []byte {
	diversifier := bytes.Repeat([]byte{id}, v)
	repeat := func(pattern []byte) []byte {
		if len(pattern) == 0 {
			return nil
		}
		length := v * ((len(pattern) + v - 1) / v)
		return bytes.Repeat(pattern, (length+len(pattern)-1)/len(pattern))[:length]
	}
	input := append(repeat(salt), repeat(password)...)
	blocks := (size + u - 1) / u
	output := make([]byte, 0, blocks*u)
	one := big.NewInt(1)
	for block := 0; block < blocks; block++ {
		digest := newHash()
		digest.Write(diversifier)
		digest.Write(input)
		sum := digest.Sum(nil)
		for round := 1; round < iterations; round++ {
			digest.Reset()
			digest.Write(sum)
			sum = digest.Sum(sum[:0])
		}
		output = append(output, sum...)
		if block == blocks-1 {
			break
		}
		spread := new(big.Int).SetBytes(bytes.Repeat(sum, (v+len(sum)-1)/len(sum))[:v])
		spread.Add(spread, one)
		for offset := 0; offset+v <= len(input); offset += v {
			chunk := new(big.Int).SetBytes(input[offset : offset+v])
			chunk.Add(chunk, spread)
			bytesOut := chunk.Bytes()
			if len(bytesOut) > v {
				bytesOut = bytesOut[len(bytesOut)-v:]
			}
			copy(input[offset:offset+v], make([]byte, v))
			copy(input[offset+v-len(bytesOut):offset+v], bytesOut)
		}
	}
	return output[:size]
}
