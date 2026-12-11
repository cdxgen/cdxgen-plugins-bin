package main

// HSS/LMS signature verification (RFC 8554, with the SHA-256/192 and
// SHAKE256 parameter sets of NIST SP 800-208, whose code points the IANA
// registries carry and RFC 9858 publishes). crypto/x509 implements none of
// this, so the LM-OTS chain recomputation (section 4.6, Algorithm 4b), the
// Merkle tree walk (section 5.4.2, Algorithm 6a) and the HSS level chain
// (section 6.3) live here, verification only.
//
// Every hash input keeps the RFC 8554 section 9.1 shape
// I || u32str(r or q) || u16str(i) || u8str(j) || value, and the four
// approved hash functions are SHA-256, SHA-256/192 (SHA-256 with the final
// 64 bits omitted), SHAKE256 with a 32-byte output and SHAKE256 with a
// 24-byte one (SP 800-208 sections 2 and 5). The TestLMSRFC9858Vectors test
// pins the implementation to the vectors RFC 9858 Appendix A publishes for
// the newer hash functions, and the stateful-certificate corpus test pins
// the committed fixtures.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"

	"golang.org/x/crypto/sha3"
)

// lmsHash is one of the four hash functions of RFC 8554 section 9.1 as SP
// 800-208 restricts them: a fixed-output digest of the whole input.
type lmsHash func(in []byte) []byte

func lmsSha256(in []byte) []byte {
	sum := sha256.Sum256(in)
	return sum[:]
}

// lmsSha256Trunc192 is SHA-256/192: the leftmost 192 bits of SHA-256
// (RFC 9858 section 2).
func lmsSha256Trunc192(in []byte) []byte {
	return lmsSha256(in)[:24]
}

func lmsShake256(outLen int) lmsHash {
	return func(in []byte) []byte {
		out := make([]byte, outLen)
		sha3.ShakeSum256(out, in)
		return out
	}
}

// lmsOtsParams is one LM-OTS parameter set: n the hash output length in
// bytes, w the Winternitz parameter, p the number of chain steps and ls
// the left-shift of the checksum (RFC 8554 Appendix B; the n=24 rows RFC
// 9858 Table 1).
type lmsOtsParams struct {
	n, w, p, ls int
	hash        lmsHash
}

// lmsOtsTypeByCode is the IANA LM-OTS registry: SHA-256 n32 codes 1 to 4,
// SHA-256/192 n24 codes 5 to 8, SHAKE256/256 n32 codes 9 to 12,
// SHAKE256/192 n24 codes 13 to 16, each with w = 1, 2, 4, 8.
var lmsOtsTypeByCode = map[uint32]lmsOtsParams{
	1:  {n: 32, w: 1, p: 265, ls: 7, hash: lmsSha256},
	2:  {n: 32, w: 2, p: 133, ls: 6, hash: lmsSha256},
	3:  {n: 32, w: 4, p: 67, ls: 4, hash: lmsSha256},
	4:  {n: 32, w: 8, p: 34, ls: 0, hash: lmsSha256},
	5:  {n: 24, w: 1, p: 200, ls: 8, hash: lmsSha256Trunc192},
	6:  {n: 24, w: 2, p: 101, ls: 6, hash: lmsSha256Trunc192},
	7:  {n: 24, w: 4, p: 51, ls: 4, hash: lmsSha256Trunc192},
	8:  {n: 24, w: 8, p: 26, ls: 0, hash: lmsSha256Trunc192},
	9:  {n: 32, w: 1, p: 265, ls: 7, hash: lmsShake256(32)},
	10: {n: 32, w: 2, p: 133, ls: 6, hash: lmsShake256(32)},
	11: {n: 32, w: 4, p: 67, ls: 4, hash: lmsShake256(32)},
	12: {n: 32, w: 8, p: 34, ls: 0, hash: lmsShake256(32)},
	13: {n: 24, w: 1, p: 200, ls: 8, hash: lmsShake256(24)},
	14: {n: 24, w: 2, p: 101, ls: 6, hash: lmsShake256(24)},
	15: {n: 24, w: 4, p: 51, ls: 4, hash: lmsShake256(24)},
	16: {n: 24, w: 8, p: 26, ls: 0, hash: lmsShake256(24)},
}

// lmsTypeMOf returns the node length m of an LMS type code: 32 for the M32
// rows, 24 for the M24 ones.
func lmsTypeMOf(code uint32) (int, bool) {
	switch code {
	case 5, 6, 7, 8, 9, 15, 16, 17, 18, 19:
		return 32, true
	case 10, 11, 12, 13, 14, 20, 21, 22, 23, 24:
		return 24, true
	}
	return 0, false
}

// lmsTypeHeight returns the tree height of an LMS type code.
func lmsTypeHeight(code uint32) (int, bool) {
	if _, ok := lmsTypeMOf(code); !ok {
		return 0, false
	}
	// Within each hash-function block of five codes the heights are 5, 10,
	// 15, 20, 25.
	return []int{5, 10, 15, 20, 25}[(int(code)-5)%5], true
}

// lmsTypeHash returns the hash function of an LMS type code's row.
func lmsTypeHash(code uint32) lmsHash {
	switch code {
	case 5, 6, 7, 8, 9:
		return lmsSha256
	case 10, 11, 12, 13, 14:
		return lmsSha256Trunc192
	case 15, 16, 17, 18, 19:
		return lmsShake256(32)
	case 20, 21, 22, 23, 24:
		return lmsShake256(24)
	}
	return nil
}

// The domain separators of RFC 8554 section 7.1.
const (
	lmsDPBLC = 0x8080
	lmsDMESG = 0x8181
	lmsDLEAF = 0x8282
	lmsDINTR = 0x8383
)

var (
	errLMSFormat = errors.New("lms: malformed signature or public key")
	errLMSBadSig = errors.New("lms: signature does not verify")
)

func lmsU32(b []byte) uint32 {
	return binary.BigEndian.Uint32(b)
}

func lmsU16(b []byte) uint16 {
	return binary.BigEndian.Uint16(b)
}

// lmsCoef is coef(S, i, w) (RFC 8554 section 3.1.3): the i-th w-bit string
// of S.
func lmsCoef(S []byte, i, w int) int {
	mask := (1 << w) - 1
	byteIndex := i * w / 8
	shift := 8 - (w*(i%(8/w)) + w)
	return int(S[byteIndex]>>uint(shift)) & mask
}

// lmsChecksum is the LM-OTS checksum (RFC 8554 section 4.4): the sum of the
// complements of the coefficients of Q, left-shifted by ls, as a 16-bit
// value.
func lmsChecksum(Q []byte, o lmsOtsParams) uint16 {
	sum := 0
	u := (8 * o.n) / o.w
	for i := 0; i < u; i++ {
		sum += (1<<o.w - 1) - lmsCoef(Q, i, o.w)
	}
	return uint16(sum << o.ls)
}

// lmsOtsCandidate recomputes the LM-OTS public key candidate Kc from a
// signature over message (RFC 8554 section 4.6, Algorithm 4b), given the
// leaf index q and the tree identifier I from the enclosing LMS signature.
func lmsOtsCandidate(I []byte, q uint32, message, signature []byte) ([]byte, error) {
	if len(signature) < 4 {
		return nil, errLMSFormat
	}
	sigType := lmsU32(signature)
	o, ok := lmsOtsTypeByCode[sigType]
	if !ok {
		return nil, errLMSFormat
	}
	if len(signature) != 4+o.n*(o.p+1) {
		return nil, errLMSFormat
	}
	C := signature[4 : 4+o.n]
	y := signature[4+o.n:]
	var qBytes [4]byte
	binary.BigEndian.PutUint32(qBytes[:], q)
	var dMesg [2]byte
	binary.BigEndian.PutUint16(dMesg[:], lmsDMESG)
	head := append(append([]byte{}, I...), qBytes[:]...)
	Q := o.hash(bytes.Join([][]byte{head, dMesg[:], C, message}, nil))
	cks := lmsChecksum(Q, o)
	var cksBytes [2]byte
	binary.BigEndian.PutUint16(cksBytes[:], cks)
	QC := append(append([]byte{}, Q...), cksBytes[:]...)
	// z[i] is y[i] advanced 2^w - 1 - a steps of the chain
	// H(I || u32str(q) || u16str(i) || u8str(j) || tmp).
	var zBuf []byte
	for i := 0; i < o.p; i++ {
		a := lmsCoef(QC, i, o.w)
		tmp := append([]byte{}, y[i*o.n:(i+1)*o.n]...)
		for j := a; j < (1<<o.w)-1; j++ {
			var d [3]byte
			binary.BigEndian.PutUint16(d[0:2], uint16(i))
			d[2] = byte(j)
			step := append(append([]byte{}, head...), d[:]...)
			step = append(step, tmp...)
			tmp = o.hash(step)
		}
		zBuf = append(zBuf, tmp...)
	}
	// Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1])
	var dPblc [2]byte
	binary.BigEndian.PutUint16(dPblc[:], lmsDPBLC)
	out := append(append([]byte{}, head...), dPblc[:]...)
	out = append(out, zBuf...)
	return o.hash(out), nil
}

// lmsPublicKey is a parsed LMS public key (RFC 8554 section 5.3):
// u32str(type) || u32str(ots_type) || I[16] || T[1].
type lmsPublicKey struct {
	lmsType uint32
	otsType uint32
	i       []byte
	t1      []byte
	m, h    int
	hash    lmsHash
}

func lmsParsePublicKey(b []byte) (*lmsPublicKey, bool) {
	if len(b) < 4 {
		return nil, false
	}
	m, ok := lmsTypeMOf(lmsU32(b))
	if !ok || len(b) != 24+m {
		return nil, false
	}
	key := &lmsPublicKey{
		lmsType: lmsU32(b),
		otsType: lmsU32(b[4:]),
		i:       b[8:24],
		t1:      b[24:],
		m:       m,
		hash:    lmsTypeHash(lmsU32(b)),
	}
	key.h, _ = lmsTypeHeight(key.lmsType)
	if _, ok := lmsOtsTypeByCode[key.otsType]; !ok {
		return nil, false
	}
	return key, true
}

// lmsVerifyLevel verifies one LMS signature of message under the public key
// (RFC 8554 section 5.4.1 and 5.4.2): the signature is
// u32str(q) || lmots_signature || u32str(type) || path, the leaf is the
// LM-OTS candidate hashed with D_LEAF, and the authentication path walks
// the tree up to T[1].
func lmsVerifyLevel(key *lmsPublicKey, message, signature []byte) error {
	ots, ok := lmsOtsTypeByCode[key.otsType]
	if !ok || key.hash == nil || key.h == 0 {
		return errLMSFormat
	}
	h, m := key.h, key.m
	if len(signature) < 4 {
		return errLMSFormat
	}
	q := lmsU32(signature)
	if uint64(q) >= uint64(1)<<uint(h) {
		return errLMSFormat
	}
	otsSigLen := 4 + ots.n*(ots.p+1)
	// The LMS type word follows the LM-OTS signature, and the
	// authentication path follows the type word.
	if len(signature) != 4+otsSigLen+4+m*h {
		return errLMSFormat
	}
	if lmsU32(signature[4+otsSigLen:]) != key.lmsType {
		return errLMSFormat
	}
	kc, err := lmsOtsCandidate(key.i, q, message, signature[4:4+otsSigLen])
	if err != nil {
		return err
	}
	// leaf = H(I || u32str(2^h + q) || D_LEAF || Kc)
	var rBytes [4]byte
	binary.BigEndian.PutUint32(rBytes[:], uint32(1)<<uint(h)+q)
	var dLeaf [2]byte
	binary.BigEndian.PutUint16(dLeaf[:], lmsDLEAF)
	leafInput := append(append([]byte{}, key.i...), rBytes[:]...)
	leafInput = append(leafInput, dLeaf[:]...)
	leafInput = append(leafInput, kc...)
	leafHash := key.hash(leafInput)
	// Tc from the authentication path (Algorithm 6a).
	path := signature[8+otsSigLen:]
	tmp := leafHash
	nodeNum := (uint64(1) << uint(h)) + uint64(q)
	var dIntr [2]byte
	binary.BigEndian.PutUint16(dIntr[:], lmsDINTR)
	for nodeNum > 1 {
		var parent [4]byte
		binary.BigEndian.PutUint32(parent[:], uint32(nodeNum/2))
		// A node_num that is odd is a right child, so the sibling from the
		// path is the left input (RFC 8554 Algorithm 6a).
		left, right := tmp, path[0:m]
		if nodeNum%2 == 1 {
			left, right = path[0:m], tmp
		}
		input := append(append([]byte{}, key.i...), parent[:]...)
		input = append(input, dIntr[:]...)
		input = append(input, left...)
		input = append(input, right...)
		tmp = key.hash(input)
		path = path[m:]
		nodeNum /= 2
	}
	if !bytes.Equal(tmp, key.t1) {
		return errLMSBadSig
	}
	return nil
}

// lmsLmsSigLen returns the length of the LMS signature a public key's row
// produces, or false when the key is malformed.
func lmsLmsSigLen(key *lmsPublicKey) (int, bool) {
	ots, ok := lmsOtsTypeByCode[key.otsType]
	if !ok {
		return 0, false
	}
	return 4 + 4 + ots.n*(ots.p+1) + 4 + key.m*key.h, true
}

// lmsVerifyHSS verifies an HSS signature (RFC 8554 sections 6.2 and 6.3):
// the public key is u32str(L) || lms_public_key, the signature
// u32str(Nspk) || (lms_signature || lms_public_key) * Nspk || lms_signature,
// each level's signature covering the public key of the level below and the
// last one the message.
func lmsVerifyHSS(publicKey []byte, message, signature []byte) error {
	if len(publicKey) < 4 {
		return errLMSFormat
	}
	L := lmsU32(publicKey)
	if L < 1 || L > 8 {
		return errLMSFormat
	}
	key, ok := lmsParsePublicKey(publicKey[4:])
	if !ok {
		return errLMSFormat
	}
	if len(signature) < 4 {
		return errLMSFormat
	}
	Nspk := lmsU32(signature)
	if Nspk != L-1 {
		return errLMSFormat
	}
	rest := signature[4:]
	for level := 0; level < int(Nspk); level++ {
		sigLen, ok := lmsLmsSigLen(key)
		if !ok {
			return errLMSFormat
		}
		// The public key of the level below follows the signature, and
		// its leading type word names its length (RFC 8554 section 6.3:
		// the signature is u32str(Nspk) || sig[0] || pub[1] || ... ||
		// pub[Nspk] || sig[Nspk]). Each level's signature covers exactly
		// that encoded key, not the rest of the signature field.
		if len(rest) < sigLen+4 {
			return errLMSFormat
		}
		m, ok := lmsTypeMOf(lmsU32(rest[sigLen : sigLen+4]))
		if !ok || len(rest) < sigLen+24+m {
			return errLMSFormat
		}
		next := rest[sigLen : sigLen+24+m]
		nextKey, ok := lmsParsePublicKey(next)
		if !ok {
			return errLMSFormat
		}
		if err := lmsVerifyLevel(key, next, rest[:sigLen]); err != nil {
			return err
		}
		key = nextKey
		rest = rest[sigLen+24+m:]
	}
	return lmsVerifyLevel(key, message, rest)
}

// lmsParameterSetName names the parameter set an HSS/LMS public key states,
// in the spelling data/crypto-pq-algorithms.json keys use: the key is u32str(L) || the top-level LMS public key, whose type code
// names the row and the set.
func lmsParameterSetName(publicKey []byte) string {
	if len(publicKey) < 28 {
		return ""
	}
	lmsType := lmsU32(publicKey[4:])
	m, ok := lmsTypeMOf(lmsType)
	if !ok || len(publicKey) != 4+24+m {
		return ""
	}
	height := []int{5, 10, 15, 20, 25}[(int(lmsType)-5)%5]
	switch {
	case lmsType >= 5 && lmsType <= 9:
		return "LMS_SHA256_M32_H" + strconv.Itoa(height)
	case lmsType >= 10 && lmsType <= 14:
		return "LMS_SHA256_M24_H" + strconv.Itoa(height)
	case lmsType >= 15 && lmsType <= 19:
		return "LMS_SHAKE_M32_H" + strconv.Itoa(height)
	case lmsType >= 20 && lmsType <= 24:
		return "LMS_SHAKE_M24_H" + strconv.Itoa(height)
	}
	return ""
}
