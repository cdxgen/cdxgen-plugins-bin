package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// keySPKI is a SubjectPublicKeyInfo with a key of whole octets.
func keySPKI(oid string, key []byte, parameters ...[]byte) []byte {
	return encodeDERElement(0x30, algorithmElement(oid, parameters...), encodeDERElement(0x03, []byte{0}, key))
}

// checkKey puts the key into a certificate and compares the parse issues. A
// key crypto/x509 accepts must leave the certificate parsed.
func checkKey(t *testing.T, name, oid string, key []byte, want string, parameters ...[]byte) {
	t.Helper()
	tbs, sigAlg, sig := baseCertificateParts(t)
	der := assembleCertificate(withTBS(tbs, tbsSPKI, keySPKI(oid, key, parameters...)), sigAlg, sig)
	got, entry := issuesOf(t, der)
	if got != want {
		t.Errorf("%s: parse issues %q, want %q", name, got, want)
	}
	if _, err := x509.ParseCertificate(der); (err == nil) != (entry.cert != nil) {
		t.Errorf("%s: %s, crypto/x509 says %v", name, entryState(entry), err)
	}
}

// encodeLittleEndian writes value as size octets.
func encodeLittleEndian(value *big.Int, size int) []byte {
	octets := value.FillBytes(make([]byte, size))
	slices.Reverse(octets)
	return octets
}

// edwardsPoint is an affine point of edwards25519. The addition and the
// decoding are those of RFC 8032 section 5.1, on their own arithmetic, so that
// the expectations below do not come from keychecks.go.
type edwardsPoint struct{ x, y *big.Int }

var (
	testPrime = func() *big.Int {
		p, _ := new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)
		return p
	}()
	// d and the group order are printed in RFC 7748 section 4.1.
	testD, _     = new(big.Int).SetString("37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
	testOrder, _ = new(big.Int).SetString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)
)

func (a edwardsPoint) add(b edwardsPoint) edwardsPoint {
	mul := func(values ...*big.Int) *big.Int {
		product := big.NewInt(1)
		for _, value := range values {
			product.Mul(product, value).Mod(product, testPrime)
		}
		return product
	}
	t := mul(testD, a.x, b.x, a.y, b.y)
	inverse := func(value *big.Int) *big.Int { return new(big.Int).ModInverse(value.Mod(value, testPrime), testPrime) }
	return edwardsPoint{
		mul(new(big.Int).Add(mul(a.x, b.y), mul(b.x, a.y)), inverse(new(big.Int).Add(big.NewInt(1), t))),
		mul(new(big.Int).Add(mul(a.y, b.y), mul(a.x, b.x)), inverse(new(big.Int).Sub(big.NewInt(1), t))),
	}
}

func (a edwardsPoint) multiply(scalar *big.Int) edwardsPoint {
	result := edwardsPoint{big.NewInt(0), big.NewInt(1)}
	for bit := scalar.BitLen() - 1; bit >= 0; bit-- {
		result = result.add(result)
		if scalar.Bit(bit) == 1 {
			result = result.add(a)
		}
	}
	return result
}

func (a edwardsPoint) isIdentity() bool { return a.x.Sign() == 0 && a.y.Cmp(big.NewInt(1)) == 0 }

// edwardsWithY is a point with the given y, if there is one.
func edwardsWithY(y *big.Int) (edwardsPoint, bool) {
	square := new(big.Int).Mul(y, y)
	denominator := new(big.Int).Mul(square, testD)
	denominator.Add(denominator, big.NewInt(1)).ModInverse(denominator, testPrime)
	x := new(big.Int).Sub(square, big.NewInt(1))
	x.Mul(x, denominator).Mod(x, testPrime)
	if x.ModSqrt(x, testPrime) == nil {
		return edwardsPoint{}, false
	}
	return edwardsPoint{x, y}, true
}

// torsionGenerator derives a point of order 8 of edwards25519: the group order
// times a point of the full group.
func torsionGenerator(t *testing.T) edwardsPoint {
	t.Helper()
	for y := int64(2); y < 200; y++ {
		point, ok := edwardsWithY(big.NewInt(y))
		if !ok {
			continue
		}
		point = point.multiply(testOrder)
		if !point.multiply(big.NewInt(4)).isIdentity() {
			if !point.multiply(big.NewInt(8)).isIdentity() {
				t.Fatal("the group order is wrong")
			}
			return point
		}
	}
	t.Fatal("no point of order 8")
	return edwardsPoint{}
}

func TestEd25519KeyChecks(t *testing.T) {
	encode := func(y *big.Int, sign byte) []byte {
		key := encodeLittleEndian(y, 32)
		key[31] |= sign << 7
		return key
	}
	generator := torsionGenerator(t)
	point := edwardsPoint{big.NewInt(0), big.NewInt(1)}
	distinct := map[string]bool{}
	for multiple := range 8 {
		for sign := range byte(2) {
			checkKey(t, "small order", oidEd25519, encode(point.y, sign), issueLowOrderKey)
		}
		distinct[point.y.String()] = true
		if multiple > 0 && point.isIdentity() {
			t.Fatalf("the generator has order %d", multiple)
		}
		point = point.add(generator)
	}
	if !point.isIdentity() || len(distinct) != 5 {
		t.Fatalf("%d values of y in the subgroup of order 8, want 5", len(distinct))
	}
	// Unreduced encodings: p is 0 and p+1 is the identity.
	for _, value := range []int64{0, 1} {
		for sign := range byte(2) {
			checkKey(t, "unreduced small order", oidEd25519, encode(new(big.Int).Add(testPrime, big.NewInt(value)), sign), issueLowOrderKey)
		}
	}
	// Every other y: valid with an x, invalid without one or unreduced.
	valid, invalid := 0, 0
	for y := int64(2); y < 60; y++ {
		want := issueInvalidPublicKey
		if found, ok := edwardsWithY(big.NewInt(y)); ok {
			want = ""
			valid++
			// A point of mixed order is not of small order.
			if mixed := found.add(generator); mixed.multiply(big.NewInt(8)).isIdentity() {
				t.Fatal("the mixed point has small order")
			} else {
				checkKey(t, "mixed order", oidEd25519, encode(mixed.y, byte(mixed.x.Bit(0))), "")
			}
		} else {
			invalid++
		}
		checkKey(t, "y = "+big.NewInt(y).String(), oidEd25519, encode(big.NewInt(y), 0), want)
	}
	if valid == 0 || invalid == 0 {
		t.Fatalf("%d valid and %d invalid values", valid, invalid)
	}
	for offset := int64(2); offset < 19; offset++ {
		checkKey(t, "unreduced", oidEd25519, encode(new(big.Int).Add(testPrime, big.NewInt(offset)), 0), issueInvalidPublicKey)
	}
	// RFC 8032 section 7.1, test 1.
	published, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	checkKey(t, "RFC 8032 test 1", oidEd25519, published, "")
}

func TestX25519KeyChecks(t *testing.T) {
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// crypto/ecdh refuses the exchange exactly when the shared secret is all
	// zero, which is what a point of small order gives.
	exchangeFails := func(key []byte) bool {
		public, err := ecdh.X25519().NewPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = secret.ECDH(public)
		return err != nil
	}
	check := func(u *big.Int, smallOrder bool) {
		t.Helper()
		for _, top := range []byte{0, 0x80} {
			key := encodeLittleEndian(u, 32)
			key[31] |= top
			if exchangeFails(key) != smallOrder {
				t.Fatalf("u = %v: crypto/ecdh disagrees with the expectation", u)
			}
			want := ""
			if smallOrder {
				want = issueLowOrderKey
			}
			checkKey(t, "u = "+u.String(), oidX25519, key, want)
		}
	}
	// u = (1+y)/(1-y) of the subgroup of order 8, and u = -1 on the twist.
	generator := torsionGenerator(t)
	point := generator
	smallOrder := map[string]bool{new(big.Int).Sub(testPrime, big.NewInt(1)).String(): true}
	for range 7 {
		inverse := new(big.Int).Sub(big.NewInt(1), point.y)
		inverse.ModInverse(inverse.Mod(inverse, testPrime), testPrime)
		u := new(big.Int).Add(big.NewInt(1), point.y)
		smallOrder[u.Mul(u, inverse).Mod(u, testPrime).String()] = true
		point = point.add(generator)
	}
	if len(smallOrder) != 5 {
		t.Fatalf("%d values of u, want 5", len(smallOrder))
	}
	for text := range smallOrder {
		u, _ := new(big.Int).SetString(text, 10)
		check(u, true)
	}
	// Every value from p to 2^255 - 1 is read modulo p.
	for offset := int64(0); offset < 19; offset++ {
		check(new(big.Int).Add(testPrime, big.NewInt(offset)), offset < 2)
	}
	// Small values of u are on the curve or on its twist; 9 is the base point.
	for u := int64(2); u < 40; u++ {
		check(big.NewInt(u), false)
	}
	// RFC 7748 section 6.1, Alice's public key.
	published, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	checkKey(t, "RFC 7748 Alice", oidX25519, published, "")
}

func TestX448KeyChecks(t *testing.T) {
	var secret, shared, public x448.Key
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	check := func(u *big.Int, smallOrder bool) {
		t.Helper()
		key := encodeLittleEndian(u, 56)
		copy(public[:], key)
		// circl reports false for a point of small order.
		if x448.Shared(&shared, &secret, &public) == smallOrder {
			t.Fatalf("u = %v: circl disagrees with the expectation", u)
		}
		want := ""
		if smallOrder {
			want = issueLowOrderKey
		}
		checkKey(t, "u = "+u.String(), oidX448, key, want)
	}
	for offset := int64(-1); offset < 20; offset++ {
		check(new(big.Int).Add(prime448, big.NewInt(offset)), offset < 2)
	}
	for u := int64(0); u < 40; u++ {
		check(big.NewInt(u), u < 2)
	}
	check(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 448), big.NewInt(1)), false)
}

func TestEd448KeyChecks(t *testing.T) {
	encode := func(y *big.Int, sign byte) []byte {
		key := encodeLittleEndian(y, 57)
		key[56] |= sign << 7
		return key
	}
	add := func(value int64) *big.Int { return new(big.Int).Add(prime448, big.NewInt(value)) }
	for _, y := range []*big.Int{big.NewInt(0), big.NewInt(1), add(-1), add(0), add(1)} {
		for sign := range byte(2) {
			checkKey(t, "small order", oidEd448, encode(y, sign), issueLowOrderKey)
		}
		// Four times the point is the identity.
		point, err := goldilocks.FromBytes(encode(new(big.Int).Mod(y, prime448), 0))
		if err != nil {
			t.Fatal(err)
		}
		point.Double()
		point.Double()
		if !point.IsIdentity() {
			t.Fatalf("y = %v does not have small order", y)
		}
	}
	valid, invalid := 0, 0
	for y := int64(2); y < 40; y++ {
		key, want := encode(big.NewInt(y), 0), issueInvalidPublicKey
		if point, err := goldilocks.FromBytes(key); err == nil {
			want = ""
			valid++
			point.Double()
			point.Double()
			if point.IsIdentity() {
				t.Fatalf("y = %d has small order", y)
			}
		} else {
			invalid++
		}
		checkKey(t, "y = "+big.NewInt(y).String(), oidEd448, key, want)
	}
	if valid == 0 || invalid == 0 {
		t.Fatalf("%d valid and %d invalid values", valid, invalid)
	}
	checkKey(t, "unreduced", oidEd448, encode(add(4), 0), issueInvalidPublicKey)
	lowBits := encode(big.NewInt(2), 0)
	for bit := range 7 {
		key := slices.Clone(lowBits)
		key[56] = 1 << bit
		checkKey(t, "low bits of the last octet", oidEd448, key, issueInvalidPublicKey)
	}
}

func TestMLKEMKeyChecks(t *testing.T) {
	key512, _, err := mlkem512.GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key1024, _, err := mlkem1024.GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded512, _ := key512.MarshalBinary()
	encoded1024, _ := key1024.MarshalBinary()
	key768, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []struct {
		name, oid string
		key       []byte
		size      int
		accepts   func([]byte) bool
	}{
		{"ML-KEM-512", "2.16.840.1.101.3.4.4.1", encoded512, 800, func(key []byte) bool {
			_, err := mlkem512.Scheme().UnmarshalBinaryPublicKey(key)
			return err == nil
		}},
		{"ML-KEM-768", "2.16.840.1.101.3.4.4.2", key768.EncapsulationKey().Bytes(), 1184, func(key []byte) bool {
			_, err := mlkem.NewEncapsulationKey768(key)
			return err == nil
		}},
		{"ML-KEM-1024", "2.16.840.1.101.3.4.4.3", encoded1024, 1568, func(key []byte) bool {
			_, err := mlkem.NewEncapsulationKey1024(key)
			return err == nil
		}},
	} {
		if len(set.key) != set.size {
			t.Fatalf("%s: %d octets, want %d", set.name, len(set.key), set.size)
		}
		// coefficient writes one 12-bit coefficient of the vector t.
		coefficient := func(index, value int) []byte {
			key := slices.Clone(set.key)
			offset := index / 2 * 3
			if index%2 == 0 {
				key[offset], key[offset+1] = byte(value), key[offset+1]&0xf0|byte(value>>8)
			} else {
				key[offset+1], key[offset+2] = key[offset+1]&0x0f|byte(value<<4), byte(value>>4)
			}
			return key
		}
		last := (set.size-32)/384*256 - 1
		zeroVector := append(make([]byte, set.size-32), set.key[set.size-32:]...)
		almostZero := slices.Clone(zeroVector)
		almostZero[set.size-33] = 0x10
		zeroSeed := append(slices.Clone(set.key[:set.size-32]), make([]byte, 32)...)
		for _, test := range []struct {
			name   string
			key    []byte
			issues string
		}{
			{"sound", set.key, ""},
			{"first coefficient 3328", coefficient(0, 3328), ""},
			{"last coefficient 3328", coefficient(last, 3328), ""},
			{"first coefficient 3329", coefficient(0, 3329), issueInvalidPublicKey},
			{"second coefficient 3329", coefficient(1, 3329), issueInvalidPublicKey},
			{"last coefficient 3329", coefficient(last, 3329), issueInvalidPublicKey},
			{"last coefficient 4095", coefficient(last, 4095), issueInvalidPublicKey},
			{"one octet short", set.key[:set.size-1], issueInvalidPublicKey},
			{"one octet long", append(slices.Clone(set.key), 0), issueInvalidPublicKey},
			{"empty", nil, issueInvalidPublicKey},
			{"vector zero", zeroVector, issueZeroKey},
			{"all zero", make([]byte, set.size), issueZeroKey},
			{"vector almost zero", almostZero, ""},
			{"seed zero", zeroSeed, ""},
		} {
			checkKey(t, set.name+" "+test.name, set.oid, test.key, test.issues)
			if accepted := set.accepts(test.key); accepted == (test.issues == issueInvalidPublicKey) {
				t.Errorf("%s %s: the library accepts it: %v", set.name, test.name, accepted)
			}
		}
		checkKey(t, set.name+" with NULL", set.oid, set.key, issueInvalidPublicKey, derNull)
	}
}

func TestMLDSAKeyChecks(t *testing.T) {
	for _, set := range []struct {
		name, oid string
		size      int
	}{
		{"ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312},
		{"ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952},
		{"ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592},
	} {
		// Every value of the packed t1 is in range, so random octets are a
		// key.
		key := make([]byte, set.size)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		zeroVector := append(slices.Clone(key[:32]), make([]byte, set.size-32)...)
		almostZero := slices.Clone(zeroVector)
		almostZero[set.size-1] = 1
		checkKey(t, set.name, set.oid, key, "")
		checkKey(t, set.name+" t1 zero", set.oid, zeroVector, issueZeroKey)
		checkKey(t, set.name+" all zero", set.oid, make([]byte, set.size), issueZeroKey)
		checkKey(t, set.name+" t1 almost zero", set.oid, almostZero, "")
		checkKey(t, set.name+" seed zero", set.oid, append(make([]byte, 32), key[32:]...), "")
		checkKey(t, set.name+" short", set.oid, key[:set.size-1], issueInvalidPublicKey)
		checkKey(t, set.name+" long", set.oid, append(slices.Clone(key), 0), issueInvalidPublicKey)
		checkKey(t, set.name+" with NULL", set.oid, key, issueInvalidPublicKey, derNull)
	}
}

func TestKeyLengthAndParameters(t *testing.T) {
	type keyType struct {
		oid string
		key []byte
	}
	base := make([]byte, 57)
	base[0] = 9
	types := map[string]keyType{
		"X25519": {oidX25519, base[:32]},
		"X448":   {oidX448, base[:56]},
		// The first y that has an x is found below.
		"Ed25519": {oidEd25519, nil},
		"Ed448":   {oidEd448, nil},
	}
	for y := int64(2); types["Ed25519"].key == nil || types["Ed448"].key == nil; y++ {
		if _, ok := edwardsWithY(big.NewInt(y)); ok && types["Ed25519"].key == nil {
			types["Ed25519"] = keyType{oidEd25519, encodeLittleEndian(big.NewInt(y), 32)}
		}
		if _, err := goldilocks.FromBytes(encodeLittleEndian(big.NewInt(y), 57)); err == nil && types["Ed448"].key == nil {
			types["Ed448"] = keyType{oidEd448, encodeLittleEndian(big.NewInt(y), 57)}
		}
	}
	// Every SLH-DSA row of the shared table, the pre-hash forms included,
	// against circl's parameter sets.
	rows := 0
	for oid, row := range mustPQTable(t) {
		if row.Family != "SLH-DSA" {
			continue
		}
		rows++
		id, err := slhdsa.IDByName("SLH-DSA-" + row.ParameterSet)
		if err != nil {
			t.Fatal(err)
		}
		size := id.Scheme().PublicKeySize()
		types[row.Name] = keyType{oid, bytes.Repeat([]byte{1}, size)}
	}
	if rows != 24 {
		t.Fatalf("%d SLH-DSA rows, want 24", rows)
	}
	for name, test := range types {
		checkKey(t, name, test.oid, test.key, "")
		checkKey(t, name+" short", test.oid, test.key[:len(test.key)-1], issueInvalidPublicKey)
		checkKey(t, name+" long", test.oid, append(slices.Clone(test.key), 0), issueInvalidPublicKey)
		checkKey(t, name+" empty", test.oid, nil, issueInvalidPublicKey)
		checkKey(t, name+" with NULL", test.oid, test.key, issueInvalidPublicKey, derNull)
	}
	// Nothing is known of the size of these.
	checkKey(t, "unknown algorithm", "1.2.3.4", []byte{1}, "", derNull)
}

// Every key type has whole octets, whether or not crypto/x509 reads it.
func TestUnusedBitsInEveryKeyType(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	accepted := 0
	for _, oid := range []string{oidX25519, oidX448, oidEd25519, oidEd448, oidRSAEncryption, oidRSAPSS, oidDSA, oidECPublicKey,
		"2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.20", "2.16.840.1.101.3.4.4.2", "1.2.3.4"} {
		size := 57
		if oid == oidEd25519 {
			size = 32
		}
		key := bytes.Repeat([]byte{0x80}, size)
		for unused := byte(1); unused < 8; unused++ {
			spki := encodeDERElement(0x30, algorithmElement(oid), encodeDERElement(0x03, []byte{unused}, key))
			got, entry := issuesOf(t, assembleCertificate(withTBS(tbs, tbsSPKI, spki), sigAlg, sig))
			if got != issueInvalidPublicKey {
				t.Errorf("%s with %d unused bits: parse issues %q", oid, unused, got)
			}
			if entry.cert != nil {
				accepted++
			}
		}
	}
	if accepted == 0 {
		t.Error("crypto/x509 accepted none of them")
	}
}

// A parsed certificate with an issue keeps every field crypto/x509 read, is
// linked to its issuer, issues others, and merges with its copies.
func TestAcceptedCertificateWithKeyIssue(t *testing.T) {
	caTBS, sigAlg, _, signer := caCertificateParts(t)
	ca := signTBS(t, caTBS, sigAlg, signer)
	subject := encodeDERElement(0x30, encodeDERElement(0x31, encodeDERElement(0x30, encodeOID("2.5.4.3"), encodeDERElement(0x0c, []byte("child")))))
	identity := append([]byte{1}, make([]byte, 31)...)
	childTBS := withTBS(withTBS(caTBS, tbsSubject, subject), tbsSPKI, keySPKI(oidEd25519, identity))
	child := signTBS(t, childTBS, sigAlg, signer)
	soundTBS := withTBS(childTBS, tbsSPKI, keySPKI(oidEd25519, func() []byte {
		key, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
		return key
	}()))
	// The identity as an Ed25519 key verifies R = identity, S = 0 on any
	// message.
	forgedAlgorithm := algorithmElement(oidEd25519)
	leafSubject := encodeDERElement(0x30, encodeDERElement(0x31, encodeDERElement(0x30, encodeOID("2.5.4.3"), encodeDERElement(0x0c, []byte("leaf")))))
	leafTBS := withTBS(withTBS(withTBS(withTBS(caTBS, tbsSignature, forgedAlgorithm), tbsIssuer, subject), tbsSubject, leafSubject), tbsExtensions,
		extensionList(encodeDERElement(0x30, encodeOID(keyUsageOID), []byte{0x04, 0x03, 0x03, 0x01, 0x00})))
	leaf := assembleCertificate(leafTBS, forgedAlgorithm, encodeDERElement(0x03, []byte{0}, identity, make([]byte, 32)))

	issues, entry := issuesOf(t, child)
	if issues != issueLowOrderKey || entry.cert == nil {
		t.Fatalf("%s, parse issues %q", entryState(entry), issues)
	}
	_, sound := issuesOf(t, signTBS(t, soundTBS, sigAlg, signer))
	got, want := *entry.material("child.crt", 1), *sound.material("child.crt", 1)
	if got.SPKISHA256 == want.SPKISHA256 || len(want.ParseIssues) != 0 {
		t.Fatal("the sound certificate is not a control")
	}
	// Only the key, the signature and what is derived from them differ.
	for _, material := range []*trustMaterial{&got, &want} {
		material.ParseIssues, material.node = nil, nil
		material.CertSHA256, material.Fingerprint = "", ""
		material.SPKISHA256, material.SPKISHA256Base64 = "", ""
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the certificate lost fields:\n%+v\n%+v", got, want)
	}

	withTrailing := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: append(slices.Clone(child), 0, 0)})
	files := map[string][]byte{"a-ca.der": ca, "b-child.der": child, "c-child.pem": withTrailing, "d-leaf.der": leaf}
	accumulator := newMaterialAccumulator()
	for _, name := range []string{"a-ca.der", "b-child.der", "c-child.pem", "d-leaf.der"} {
		for _, entry := range parseFileMaterials(files[name], name, "generic", &warningList{}) {
			accumulator.add(entry.material, entry.location)
		}
	}
	materials := accumulator.resolve()
	linkIssuers(materials, accumulator.certs)
	bySubject := map[string]trustMaterial{}
	for _, material := range materials {
		bySubject[material.Name] = material
	}
	if len(materials) != 3 {
		t.Fatalf("%d materials, want 3", len(materials))
	}
	merged := bySubject["child"]
	if strings.Join(merged.ParseIssues, ",") != issueLowOrderKey+","+issueTrailingData {
		t.Errorf("merged parse issues %v", merged.ParseIssues)
	}
	if !slices.Equal(merged.Issuers, []string{bySubject["issue codes"].CertSHA256}) {
		t.Errorf("issuers of the child: %v", merged.Issuers)
	}
	if !slices.Equal(bySubject["leaf"].Issuers, []string{merged.CertSHA256}) {
		t.Errorf("issuers of the leaf: %v", bySubject["leaf"].Issuers)
	}
}
