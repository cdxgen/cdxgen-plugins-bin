package main

// XMSS and XMSS^MT signature verification (RFC 8391, with the SHA-256/192
// and SHAKE256 parameter sets of NIST SP 800-208 sections 5.2 to 5.5 and
// the X.509 conventions of RFC 9802). crypto/x509 implements none of this,
// so the WOTS+ chain recomputation (section 3.1.6, Algorithm 6), the L-tree
// (section 4.1.5, Algorithm 8), the root recomputation from an
// authentication path (section 4.1.10, Algorithm 13) and the layered walk
// of XMSS^MT (section 4.2.5, Algorithm 17) live here, verification only.
//
// The RFC 8391 SHA-512, SHAKE128 and SHAKE512 sets are not approved by
// SP 800-208, are absent from the shared table, and verify nothing here:
// an unapproved type code is an uncheckable algorithm, not a failure.
// The committed certificates pin the SHA-256 rows, which RFC 8391 marks
// REQUIRED, and the corpus test covers the parameter sets the fixtures
// use (XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256, both type code 1; the
// codes collide, and RFC 9802 sections 4.2 and 4.3 separate them with the
// id-xmss and id-xmssmt algorithm OIDs).

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"

	"golang.org/x/crypto/sha3"
)

// xmssKind is one of the four hash functions SP 800-208 approves, with its
// output length n and function-prefix width. SP 800-208 sections 5.2 to
// 5.5 instantiate the keyed functions as trunc(SHA-256 or SHAKE256,
// toByte(x, prefix) || KEY || M): a 32-byte prefix for the n = 32 rows,
// a 4-byte one for the 192-bit rows, truncated to n bytes.
type xmssKind struct {
	n       int
	prefix  int
	useSHA2 bool
}

var (
	xmssSHA256     = xmssKind{n: 32, prefix: 32, useSHA2: true}
	xmssSHA256_192 = xmssKind{n: 24, prefix: 4, useSHA2: true}
	xmssSHAKE256   = xmssKind{n: 32, prefix: 32}
	xmssSHAKE192   = xmssKind{n: 24, prefix: 4}
)

// xmssParams is one XMSS or XMSS^MT parameter set: n, h the total tree
// height, d the layers of an XMSS^MT (1 for plain XMSS), the hash function
// and the set name the shared table keys use (RFC 8391 sections 4.1.1 and
// 4.2.1; SP 800-208 tables 10 to 17).
type xmssParams struct {
	n, h, d int
	kind    xmssKind
	setName string
}

// xmssLen is the WOTS+ length for w = 16 (RFC 8391 section 3.1.1): len_1
// = 2n, len_2 = 3, len = 2n + 3, so 67 for n = 32 and 51 for n = 24,
// matching the len column of the SP 800-208 tables.
func xmssLen(n int) int { return 2*n + 3 }

// xmssCombo orders the eight layer and height combinations an XMSS^MT
// family uses; the type codes of each family run in this order (RFC 8391
// Appendix C; SP 800-208 tables 11, 13, 15 and 17).
var xmssCombo = [...]struct{ h, d int }{
	{20, 2}, {20, 4}, {40, 2}, {40, 4}, {40, 8}, {60, 3}, {60, 6}, {60, 12},
}

// xmssParamByCode is the XMSS part of the IANA XMSS parameter registry:
// SHA-256 codes 1 to 3 (RFC 8391 Appendix B), SHA-256/192 codes 13 to 15,
// SHAKE256/256 codes 16 to 18 and SHAKE256/192 codes 19 to 21 (SP 800-208
// section 6.1).
var xmssParamByCode = map[uint32]*xmssParams{
	1:  {n: 32, h: 10, d: 1, kind: xmssSHA256, setName: "XMSS-SHA2_10_256"},
	2:  {n: 32, h: 16, d: 1, kind: xmssSHA256, setName: "XMSS-SHA2_16_256"},
	3:  {n: 32, h: 20, d: 1, kind: xmssSHA256, setName: "XMSS-SHA2_20_256"},
	13: {n: 24, h: 10, d: 1, kind: xmssSHA256_192, setName: "XMSS-SHA2_10_192"},
	14: {n: 24, h: 16, d: 1, kind: xmssSHA256_192, setName: "XMSS-SHA2_16_192"},
	15: {n: 24, h: 20, d: 1, kind: xmssSHA256_192, setName: "XMSS-SHA2_20_192"},
	16: {n: 32, h: 10, d: 1, kind: xmssSHAKE256, setName: "XMSS-SHAKE256_10_256"},
	17: {n: 32, h: 16, d: 1, kind: xmssSHAKE256, setName: "XMSS-SHAKE256_16_256"},
	18: {n: 32, h: 20, d: 1, kind: xmssSHAKE256, setName: "XMSS-SHAKE256_20_256"},
	19: {n: 24, h: 10, d: 1, kind: xmssSHAKE192, setName: "XMSS-SHAKE256_10_192"},
	20: {n: 24, h: 16, d: 1, kind: xmssSHAKE192, setName: "XMSS-SHAKE256_16_192"},
	21: {n: 24, h: 20, d: 1, kind: xmssSHAKE192, setName: "XMSS-SHAKE256_20_192"},
}

// xmssmtParamByCode is the XMSS^MT part of the same registry: codes 1 to 8
// for SHA-256 (RFC 8391 Appendix C), 33 to 40 for SHA-256/192, 41 to 48
// for SHAKE256/256 and 49 to 56 for SHAKE256/192 (SP 800-208 section
// 6.1). The codes collide with the XMSS registry on purpose; the id-xmss
// and id-xmssmt algorithm OIDs of the SubjectPublicKeyInfo tell the two
// apart (RFC 9802 sections 4.2 and 4.3).
var xmssmtParamByCode = func() map[uint32]*xmssParams {
	m := make(map[uint32]*xmssParams, 32)
	family := func(base uint32, kind xmssKind, mid string) {
		for i, c := range xmssCombo {
			m[base+uint32(i)] = &xmssParams{
				n:       kind.n,
				h:       c.h,
				d:       c.d,
				kind:    kind,
				setName: "XMSSMT-" + mid + "_" + strconv.Itoa(c.h) + "/" + strconv.Itoa(c.d) + "_" + strconv.Itoa(kind.n*8),
			}
		}
	}
	family(1, xmssSHA256, "SHA2")
	family(33, xmssSHA256_192, "SHA2")
	family(41, xmssSHAKE256, "SHAKE256")
	family(49, xmssSHAKE192, "SHAKE256")
	return m
}()

var (
	errXMSSFormat      = errors.New("xmss: malformed signature or public key")
	errXMSSBadSig      = errors.New("xmss: signature does not verify")
	errXMSSUnsupported = errors.New("xmss: parameter set is not one SP 800-208 approves")
)

// xmssHash is the keyed function family of the parameter set: the prefix
// toByte(x, prefix), the function byte x at its big-endian end, then KEY,
// then M, truncated to n bytes for F, H, PRF and H_msg alike (RFC 8391
// section 5.1; SP 800-208 sections 5.2 to 5.5).
type xmssHash func(function byte, key, message []byte) []byte

func xmssHashOf(kind xmssKind) xmssHash {
	return func(function byte, key, message []byte) []byte {
		prefix := make([]byte, kind.prefix)
		prefix[kind.prefix-1] = function
		in := append(append(prefix, key...), message...)
		if kind.useSHA2 {
			full := sha256.Sum256(in)
			return full[:kind.n]
		}
		out := make([]byte, kind.n)
		sha3.ShakeSum256(out, in)
		return out
	}
}

// xmssADRS is the 32-byte address of RFC 8391 section 2.5: layer (4),
// tree (8), type (4), then one word the type names OTS address or L-tree
// address (zero padding for a hash tree address), then chain address or
// tree height, then hash address or tree index, then keyAndMask. Setting
// the type zeroes the words after it, as section 2.5 requires.
type xmssADRS [32]byte

func (a *xmssADRS) setLayer(l uint32) { binary.BigEndian.PutUint32(a[0:4], l) }

func (a *xmssADRS) setTree(t uint64) { binary.BigEndian.PutUint64(a[4:12], t) }

func (a *xmssADRS) setType(t uint32) {
	binary.BigEndian.PutUint32(a[12:16], t)
	for i := 16; i < 32; i++ {
		a[i] = 0
	}
}

func (a *xmssADRS) setOTSAddress(q uint32)   { binary.BigEndian.PutUint32(a[16:20], q) }
func (a *xmssADRS) setLTreeAddress(l uint32) { binary.BigEndian.PutUint32(a[16:20], l) }
func (a *xmssADRS) setChainAddress(c uint32) { binary.BigEndian.PutUint32(a[20:24], c) }
func (a *xmssADRS) setTreeHeight(h uint32)   { binary.BigEndian.PutUint32(a[20:24], h) }
func (a *xmssADRS) setHashAddress(i uint32)  { binary.BigEndian.PutUint32(a[24:28], i) }
func (a *xmssADRS) setTreeIndex(i uint32)    { binary.BigEndian.PutUint32(a[24:28], i) }
func (a *xmssADRS) getTreeIndex() uint32     { return binary.BigEndian.Uint32(a[24:28]) }
func (a *xmssADRS) setKeyAndMask(k uint32)   { binary.BigEndian.PutUint32(a[28:32], k) }

const (
	xmssTypeOTS      = 0
	xmssTypeLTree    = 1
	xmssTypeHashTree = 2
)

// xmssPRF is PRF(SEED, ADRS), the key SEED and the message the address
// (RFC 8391 section 5.1).
func xmssPRF(hash xmssHash, seed []byte, adrs *xmssADRS) []byte {
	return hash(3, seed, adrs[:])
}

// xmssChain is the chaining function (RFC 8391 section 3.1.2, Algorithm
// 2): s steps of F(KEY, tmp XOR BM), the hash address running i to
// i+s-1.
func xmssChain(hash xmssHash, seed []byte, adrs *xmssADRS, x []byte, i, s int) []byte {
	tmp := append([]byte{}, x...)
	for j := i; j < i+s; j++ {
		adrs.setHashAddress(uint32(j))
		adrs.setKeyAndMask(0)
		key := xmssPRF(hash, seed, adrs)
		adrs.setKeyAndMask(1)
		bm := xmssPRF(hash, seed, adrs)
		for k := range tmp {
			tmp[k] ^= bm[k]
		}
		tmp = hash(0, key, tmp)
	}
	return tmp
}

// xmssRandHash is RAND_HASH (RFC 8391 section 4.1.4, Algorithm 7): the
// two children masked with the two bitmask halves and hashed with H.
func xmssRandHash(hash xmssHash, seed []byte, adrs *xmssADRS, left, right []byte) []byte {
	adrs.setKeyAndMask(0)
	key := xmssPRF(hash, seed, adrs)
	adrs.setKeyAndMask(1)
	bm0 := xmssPRF(hash, seed, adrs)
	adrs.setKeyAndMask(2)
	bm1 := xmssPRF(hash, seed, adrs)
	masked := make([]byte, 0, len(left)+len(right))
	for i := range left {
		masked = append(masked, left[i]^bm0[i])
	}
	for i := range right {
		masked = append(masked, right[i]^bm1[i])
	}
	return hash(1, key, masked)
}

// xmssBaseW is base_w (RFC 8391 section 2.6, Algorithm 1): the input read
// as a stream of lg(w)-bit chunks, w = 16 here so one nibble each. The
// callers keep outLen within 8 * len(in) / 4, as the algorithm requires.
func xmssBaseW(in []byte, outLen int) []int {
	out := make([]int, outLen)
	pos := 0
	bits := 0
	for i := 0; i < outLen; i++ {
		if bits == 0 {
			pos++
			bits = 8
		}
		bits -= 4
		out[i] = int(in[pos-1]>>uint(bits)) & 0x0F
	}
	return out
}

// xmssWOTSPkFromSig is WOTS_pkFromSig (RFC 8391 section 3.1.6, Algorithm
// 6): the chains of the signature advanced from msg[i] to the end of
// each chain give the candidate WOTS+ public key. m is the n-byte digest
// M', not the raw message.
func xmssWOTSPkFromSig(hash xmssHash, seed []byte, adrs *xmssADRS, sig, m []byte, n int) []byte {
	w := 16
	len1 := 2 * n
	len2 := 3
	length := len1 + len2
	msg := xmssBaseW(m, len1)
	csum := 0
	for i := 0; i < len1; i++ {
		csum += w - 1 - msg[i]
	}
	// The checksum shifted left by 8 - (len_2 * lg(w)) mod 8 bits, as the
	// two bytes toByte(csum, 2), then base_w to len_2 chunks.
	csum <<= 8 - (len2*4)%8
	var csumBytes [2]byte
	binary.BigEndian.PutUint16(csumBytes[:], uint16(csum))
	msg = append(msg, xmssBaseW(csumBytes[:], len2)...)
	pk := make([]byte, 0, length*n)
	// The address arrives typed OTS from xmssRootFromSig, which set the
	// leaf address; only the chain, hash and keyAndMask words change here.
	for i := 0; i < length; i++ {
		adrs.setChainAddress(uint32(i))
		pk = append(pk, xmssChain(hash, seed, adrs, sig[i*n:(i+1)*n], msg[i], w-1-msg[i])...)
	}
	return pk
}

// xmssLtree is the L-tree (RFC 8391 section 4.1.5, Algorithm 8): the
// WOTS+ public key compressed to one n-byte node. The odd node of a
// level moves up unchanged, so the work happens in place.
func xmssLtree(hash xmssHash, seed []byte, adrs *xmssADRS, pk []byte, n int) []byte {
	nodes := append([]byte{}, pk...)
	length := len(nodes) / n
	// The address arrives typed L-tree with the leaf address set.
	height := uint32(0)
	adrs.setTreeHeight(height)
	for length > 1 {
		for i := 0; i < length/2; i++ {
			adrs.setTreeIndex(uint32(i))
			copy(nodes[i*n:(i+1)*n], xmssRandHash(hash, seed, adrs, nodes[(2*i)*n:(2*i+1)*n], nodes[(2*i+1)*n:(2*i+2)*n]))
		}
		if length%2 == 1 {
			copy(nodes[(length/2)*n:(length/2+1)*n], nodes[(length-1)*n:length*n])
		}
		length = (length + 1) / 2
		height++
		adrs.setTreeHeight(height)
	}
	return nodes[:n]
}

// xmssRootFromSig is XMSS_rootFromSig (RFC 8391 section 4.1.10, Algorithm
// 13): the WOTS+ candidate at the leaf address, the L-tree, then the
// authentication path walked to the root under the hash tree address.
func xmssRootFromSig(hash xmssHash, params *xmssParams, idxLeaf uint32, sigOts, auth, mPrime, seed []byte, adrs *xmssADRS) []byte {
	n := params.n
	height := params.h / params.d
	work := *adrs
	work.setType(xmssTypeOTS)
	work.setOTSAddress(idxLeaf)
	pkOts := xmssWOTSPkFromSig(hash, seed, &work, sigOts, mPrime, n)
	work.setType(xmssTypeLTree)
	work.setLTreeAddress(idxLeaf)
	node := xmssLtree(hash, seed, &work, pkOts, n)
	work.setType(xmssTypeHashTree)
	work.setTreeIndex(idxLeaf)
	for k := 0; k < height; k++ {
		work.setTreeHeight(uint32(k))
		var next []byte
		if (idxLeaf>>uint(k))&1 == 0 {
			work.setTreeIndex(work.getTreeIndex() / 2)
			next = xmssRandHash(hash, seed, &work, node, auth[k*n:(k+1)*n])
		} else {
			work.setTreeIndex((work.getTreeIndex() - 1) / 2)
			next = xmssRandHash(hash, seed, &work, auth[k*n:(k+1)*n], node)
		}
		node = next
	}
	return node
}

// xmssHMsg is the message digest M' = H_msg(r || root || toByte(idx, n),
// M) (RFC 8391 sections 4.1.9 and 4.2.4; the index is padded to n bytes,
// whatever the ceil(h/8) width of the signature's own index is).
func xmssHMsg(hash xmssHash, kind xmssKind, r, root []byte, idx uint64, idxWidth int, message []byte) []byte {
	key := make([]byte, 0, len(r)+len(root)+kind.n)
	key = append(key, r...)
	key = append(key, root...)
	// toByte(idx, n): the big-endian index right-aligned in n bytes,
	// whatever the width the signature's own index has.
	pad := make([]byte, kind.n)
	for i := 0; i < idxWidth && i < kind.n; i++ {
		pad[kind.n-1-i] = byte(idx >> (8 * i))
	}
	key = append(key, pad...)
	return hash(2, key, message)
}

// xmssVerifySig verifies an XMSS (mt false) or XMSS^MT (mt true)
// signature over the message against the raw RFC 9802 public key, the
// four-octet type code followed by the root and the public seed (RFC
// 9802 section 5). Which of the two registries the type code names is
// the caller's knowledge from the algorithm OID.
func xmssVerifySig(mt bool, publicKey []byte, message, signature []byte) error {
	params := xmssParamsOf(mt, publicKey)
	if params == nil {
		return errXMSSUnsupported
	}
	return xmssVerifyWithParams(params, publicKey, message, signature)
}

func xmssParamsOf(mt bool, publicKey []byte) *xmssParams {
	if len(publicKey) < 4 {
		return nil
	}
	code := binary.BigEndian.Uint32(publicKey)
	if mt {
		return xmssmtParamByCode[code]
	}
	return xmssParamByCode[code]
}

func xmssVerifyWithParams(params *xmssParams, publicKey []byte, message, signature []byte) error {
	n := params.n
	if len(publicKey) != 4+2*n {
		return errXMSSFormat
	}
	root := publicKey[4 : 4+n]
	seed := publicKey[4+n:]
	hash := xmssHashOf(params.kind)
	length := xmssLen(n)
	if params.d == 1 {
		// XMSS signature: idx_sig(4) || r(n) || sig_ots(len*n) ||
		// auth(h*n) (RFC 8391 section 4.1.8).
		want := 4 + n + (length+params.h)*n
		if len(signature) != want {
			return errXMSSFormat
		}
		idx := binary.BigEndian.Uint32(signature)
		if uint64(idx) >= uint64(1)<<uint(params.h) {
			return errXMSSFormat
		}
		r := signature[4 : 4+n]
		sigOts := signature[4+n : 4+n+length*n]
		auth := signature[4+n+length*n:]
		// XMSS_verify (Algorithm 14) verifies inside the all-zero
		// address.
		adrs := &xmssADRS{}
		mPrime := xmssHMsg(hash, params.kind, r, root, uint64(idx), 4, message)
		node := xmssRootFromSig(hash, params, idx, sigOts, auth, mPrime, seed, adrs)
		if !bytes.Equal(node, root) {
			return errXMSSBadSig
		}
		return nil
	}
	// XMSS^MT signature: idx_sig(ceil(h/8)) || r(n) || d reduced
	// signatures of (h/d + len)*n bytes each (RFC 8391 section 4.2.3).
	idxBytes := (params.h + 7) / 8
	layerHeight := params.h / params.d
	want := idxBytes + n + params.d*(length+layerHeight)*n
	if len(signature) != want {
		return errXMSSFormat
	}
	idx := uint64(0)
	for i := 0; i < idxBytes; i++ {
		idx = idx<<8 | uint64(signature[i])
	}
	r := signature[idxBytes : idxBytes+n]
	mPrime := xmssHMsg(hash, params.kind, r, root, idx, idxBytes, message)
	// XMSSMT_verify (Algorithm 17): the (h/d) least significant bits of
	// the index pick the leaf of the bottom tree, the rest is the bottom
	// tree's address; each layer's root is signed by the tree above it.
	idxTree := idx >> uint(layerHeight)
	idxLeaf := uint32(idx) & ((1 << uint(layerHeight)) - 1)
	rest := signature[idxBytes+n:]
	adrs := &xmssADRS{}
	for layer := 0; layer < params.d; layer++ {
		if len(rest) < (length+layerHeight)*n {
			return errXMSSFormat
		}
		adrs.setLayer(uint32(layer))
		adrs.setTree(idxTree)
		node := xmssRootFromSig(hash, params, idxLeaf, rest[:length*n], rest[length*n:(length+layerHeight)*n], mPrime, seed, adrs)
		mPrime = node
		rest = rest[(length+layerHeight)*n:]
		if layer < params.d-1 {
			idxLeaf = uint32(idxTree) & ((1 << uint(layerHeight)) - 1)
			idxTree >>= uint(layerHeight)
		}
	}
	if !bytes.Equal(mPrime, root) {
		return errXMSSBadSig
	}
	return nil
}

// xmssParameterSetName names the parameter set an XMSS (mt false) or
// XMSS^MT (mt true) public key states, in the spelling
// data/crypto-pq-algorithms.json keys use: the
// four-octet type code of RFC 9802 section 5. An unapproved code returns
// no name.
func xmssParameterSetName(mt bool, publicKey []byte) string {
	if params := xmssParamsOf(mt, publicKey); params != nil {
		return params.setName
	}
	return ""
}
