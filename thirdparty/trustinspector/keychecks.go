package main

import (
	"math/big"
	"strings"
)

// Checks of a certificate's public key that crypto/x509 leaves out. It reads
// X25519, X448, Ed448, ML-KEM and SLH-DSA keys as opaque octets, takes any 32
// octets as an Ed25519 key, and says nothing of a key that is well formed and
// gives no security.

var (
	bigOne   = big.NewInt(1)
	prime255 = new(big.Int).Sub(new(big.Int).Lsh(bigOne, 255), big.NewInt(19))
	// prime448 is 2^448 - 2^224 - 1.
	prime448 = new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Lsh(bigOne, 448), new(big.Int).Lsh(bigOne, 224)), bigOne)
	// The Edwards curve constants d of RFC 8032 sections 5.1 and 5.2:
	// -121665/121666 and -39081.
	edwards25519D = new(big.Int).Mod(new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), prime255)), prime255)
	edwards448D   = big.NewInt(-39081)
)

// mlKEMModulus is q of FIPS 203 section 2.4.
const mlKEMModulus = 3329

// publicKeyIssue is the parse issue code of a key that is damaged or gives no
// security, or "" when these checks find nothing. RSA, DSA and EC keys are left
// to crypto/x509, apart from the unused bits it shifts away.
func publicKeyIssue(key spkiInfo) string {
	if key.unusedBits {
		return issueInvalidPublicKey
	}
	size := publicKeySize(key)
	if size == 0 {
		return ""
	}
	if key.hasParameters || len(key.keyBody) != size {
		return issueInvalidPublicKey
	}
	body := key.keyBody
	switch key.oid {
	case oidX25519:
		// RFC 7748 section 5: the top bit is ignored, and a value of p or
		// more is accepted and reduced.
		u := littleEndian(body)
		u.SetBit(u, 255, 0)
		if montgomerySmallOrder(u, bigOne, 486662, 3, prime255) {
			return issueLowOrderKey
		}
	case oidX448:
		if montgomerySmallOrder(littleEndian(body), bigOne, 156326, 2, prime448) {
			return issueLowOrderKey
		}
	case oidEd25519:
		y := littleEndian(body)
		y.SetBit(y, 255, 0)
		// u = (1+y)/(1-y) is the same point on curve25519 (RFC 7748 section
		// 4.1).
		if montgomerySmallOrder(new(big.Int).Add(bigOne, y), new(big.Int).Sub(bigOne, y), 486662, 3, prime255) {
			return issueLowOrderKey
		}
		// x^2 = (y^2 - 1) / (d y^2 + 1), RFC 8032 section 5.1.3.
		if !edwardsDecodes(y, edwards25519D, 1, prime255) {
			return issueInvalidPublicKey
		}
	case oidEd448:
		y := littleEndian(body)
		y.SetBit(y, 455, 0)
		// The cofactor is 4: y is 1 for the identity, -1 for the point of
		// order 2 and 0 for the two of order 4.
		reduced := new(big.Int).Mod(y, prime448)
		if reduced.Cmp(bigOne) <= 0 || new(big.Int).Add(reduced, bigOne).Cmp(prime448) == 0 {
			return issueLowOrderKey
		}
		// x^2 = (y^2 - 1) / (d y^2 - 1), RFC 8032 section 5.2.3.
		if !edwardsDecodes(y, edwards448D, -1, prime448) {
			return issueInvalidPublicKey
		}
	default:
		switch {
		case strings.HasPrefix(key.name, "ML-KEM-"):
			// The key is the vector t, then the 32-octet seed rho.
			vector := body[:size-32]
			if allZero(vector) {
				return issueZeroKey
			}
			if !mlKEMReduced(vector) {
				return issueInvalidPublicKey
			}
		case strings.HasPrefix(key.name, "ML-DSA-"):
			// The key is the 32-octet seed rho, then the vector t1.
			if allZero(body[32:]) {
				return issueZeroKey
			}
		}
	}
	return ""
}

// publicKeySize is the length in octets of a key whose type fixes it and whose
// AlgorithmIdentifier has no parameters, or 0 for every other key. The lengths
// are in RFC 7748 section 5, RFC 8032 sections 5.1.5 and 5.2.5, FIPS 203 table
// 3, FIPS 204 table 2 and FIPS 205 table 2. RFC 8410 section 3, RFC 9935, RFC
// 9881 and RFC 9909 forbid the parameters, the last one for the pre-hash forms
// too, which have the same key.
func publicKeySize(key spkiInfo) int {
	switch key.oid {
	case oidX25519, oidEd25519:
		return 32
	case oidX448:
		return 56
	case oidEd448:
		return 57
	}
	switch key.name {
	case "ML-KEM-512":
		return 800
	case "ML-KEM-768":
		return 1184
	case "ML-KEM-1024":
		return 1568
	case "ML-DSA-44":
		return 1312
	case "ML-DSA-65":
		return 1952
	case "ML-DSA-87":
		return 2592
	}
	if _, set, isSLHDSA := strings.Cut(key.name, "SLH-DSA-SHA"); isSLHDSA {
		switch {
		case strings.Contains(set, "-128"):
			return 32
		case strings.Contains(set, "-192"):
			return 48
		case strings.Contains(set, "-256"):
			return 64
		}
	}
	return 0
}

// littleEndian reads octets as an unsigned little-endian number.
func littleEndian(octets []byte) *big.Int {
	reversed := make([]byte, len(octets))
	for index, octet := range octets {
		reversed[len(octets)-1-index] = octet
	}
	return new(big.Int).SetBytes(reversed)
}

// montgomerySmallOrder reports whether the point with u = x/z on
// v^2 = u^3 + a u^2 + u, or on its twist, is the point at infinity after the
// given number of doublings. Three doublings find every small order of
// curve25519 (cofactor 8, twist 4) and two every one of curve448 (cofactor 4,
// twist 4).
func montgomerySmallOrder(x, z *big.Int, a int64, doublings int, p *big.Int) bool {
	x, z = new(big.Int).Mod(x, p), new(big.Int).Mod(z, p)
	for range doublings {
		// x' = (x^2 - z^2)^2, z' = 4xz (x^2 + a xz + z^2)
		xx, zz, xz := new(big.Int).Mul(x, x), new(big.Int).Mul(z, z), new(big.Int).Mul(x, z)
		difference := new(big.Int).Sub(xx, zz)
		sum := new(big.Int).Add(xx, zz)
		sum.Add(sum, new(big.Int).Mul(big.NewInt(a), xz))
		x = difference.Mod(difference.Mul(difference, difference), p)
		z = sum.Mod(sum.Mul(sum, xz.Lsh(xz, 2)), p)
	}
	return z.Sign() == 0
}

// edwardsDecodes reports whether y is reduced and x^2 = (y^2 - 1) / (d y^2 +
// sign) has a solution. d is not a square, so the denominator is never zero.
// The remaining rule of RFC 8032, no sign bit with x = 0, is about y = 1 and
// y = -1, which are of small order.
func edwardsDecodes(y, d *big.Int, sign int64, p *big.Int) bool {
	if y.Cmp(p) >= 0 {
		return false
	}
	square := new(big.Int).Mul(y, y)
	denominator := new(big.Int).Mul(square, d)
	denominator.Add(denominator, big.NewInt(sign))
	ratio := square.Sub(square, bigOne)
	// A quotient is a square exactly when the product is.
	return big.Jacobi(ratio.Mod(ratio.Mul(ratio, denominator), p), p) >= 0
}

// mlKEMReduced is the modulus check of FIPS 203 section 7.2: every 12-bit
// coefficient is below q.
func mlKEMReduced(vector []byte) bool {
	for ; len(vector) >= 3; vector = vector[3:] {
		first := int(vector[0]) | int(vector[1]&0x0f)<<8
		second := int(vector[1]>>4) | int(vector[2])<<4
		if first >= mlKEMModulus || second >= mlKEMModulus {
			return false
		}
	}
	return true
}

func allZero(octets []byte) bool {
	for _, octet := range octets {
		if octet != 0 {
			return false
		}
	}
	return true
}
