package main

// The signature algorithms crypto/x509 cannot check, routed by their OID to
// the verifiers of this package: ML-DSA (crypto/mldsa), SLH-DSA and
// HashSLH-DSA (circl), HSS/LMS (lms.go), XMSS and XMSS^MT (xmss.go), SM2 and
// SM3-with-RSA (gmsm, GB/T 32918 and GM/T 0006). HashML-DSA is not routed:
// RFC 9881 section 8.3 forbids it in certificates, so its signatures are
// uncheckable. The entries' OIDs match the vendored
// crypto-pq-algorithms.json rows and the GM/T identifiers, and
// TestPostQuantumSignatureRouting pins that agreement.
//
// The contract every route keeps, which node.check relies on: the returned
// error either wraps errPQUncheckable (the signature cannot be decided: the
// key body carries no key of the algorithm, or names a parameter set no
// implementation here covers, or the signer used a distinguishing ID the
// certificate does not state) or it does not (the signature was checked and
// found invalid, or the signature field itself is malformed).

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
)

// errPQUncheckable marks a signature that cannot be decided, not one that
// is wrong.
var errPQUncheckable = errors.New("pq: the signature cannot be checked")

type pqSigKind int

const (
	pqMldsaPure     pqSigKind = iota // 2.16.840.1.101.3.4.3.17 to .19
	pqSlhdsaPure                     // .20 to .31
	pqSlhdsaPreHash                  // .35 to .46, FIPS 205 section 10.2
	pqHssLms                         // 1.2.840.113549.1.9.16.3.17
	pqXmss                           // 1.3.6.1.5.5.7.6.34
	pqXmssmt                         // 1.3.6.1.5.5.7.6.35
	pqSM2                            // 1.2.156.10197.1.501, sm2sign-with-sm3
	pqSM3RSA                         // 1.2.156.10197.1.504, sm3WithRSAEncryption
)

// pqSigAlg is one routed signature algorithm: the kind, and for the
// parameterised families the parameter set the OID names.
type pqSigAlg struct {
	kind pqSigKind
	// mldsa is the ML-DSA mode of the OID, for the pure rows.
	mldsa *mldsaMode
	// slhdsa is the base SLH-DSA parameter set of the OID, for pure and
	// pre-hash rows.
	slhdsa slhdsa.ID
	// preHash is the PH function of a pre-hash row (0 for pure): a
	// crypto.Hash for the SHA-256 and SHA-512 rows, an xof.ID for the
	// SHAKE rows with preHashXof set.
	preHash    crypto.Hash
	xofPre     xof.ID
	preHashXof bool
}

var pqSigAlgByOID = map[string]pqSigAlg{
	// ML-DSA pure (FIPS 204).
	"2.16.840.1.101.3.4.3.17": {kind: pqMldsaPure, mldsa: &mldsaMode44},
	"2.16.840.1.101.3.4.3.18": {kind: pqMldsaPure, mldsa: &mldsaMode65},
	"2.16.840.1.101.3.4.3.19": {kind: pqMldsaPure, mldsa: &mldsaMode87},
	// SLH-DSA pure (FIPS 205).
	"2.16.840.1.101.3.4.3.20": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHA2_128s},
	"2.16.840.1.101.3.4.3.21": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHA2_128f},
	"2.16.840.1.101.3.4.3.22": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHA2_192s},
	"2.16.840.1.101.3.4.3.23": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHA2_192f},
	"2.16.840.1.101.3.4.3.24": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHA2_256s},
	"2.16.840.1.101.3.4.3.25": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHA2_256f},
	"2.16.840.1.101.3.4.3.26": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHAKE_128s},
	"2.16.840.1.101.3.4.3.27": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHAKE_128f},
	"2.16.840.1.101.3.4.3.28": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHAKE_192s},
	"2.16.840.1.101.3.4.3.29": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHAKE_192f},
	"2.16.840.1.101.3.4.3.30": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHAKE_256s},
	"2.16.840.1.101.3.4.3.31": {kind: pqSlhdsaPure, slhdsa: slhdsa.SHAKE_256f},
	// HashSLH-DSA (FIPS 205 section 10.2): the SHA-256 rows pre-hash with
	// SHA-256, the SHA-512 rows with SHA-512, the SHAKE128 rows with
	// SHAKE-128 and the SHAKE256 rows with SHAKE-256, the same PH the
	// parameter name states.
	"2.16.840.1.101.3.4.3.35": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHA2_128s, preHash: crypto.SHA256},
	"2.16.840.1.101.3.4.3.36": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHA2_128f, preHash: crypto.SHA256},
	"2.16.840.1.101.3.4.3.37": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHA2_192s, preHash: crypto.SHA512},
	"2.16.840.1.101.3.4.3.38": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHA2_192f, preHash: crypto.SHA512},
	"2.16.840.1.101.3.4.3.39": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHA2_256s, preHash: crypto.SHA512},
	"2.16.840.1.101.3.4.3.40": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHA2_256f, preHash: crypto.SHA512},
	"2.16.840.1.101.3.4.3.41": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHAKE_128s, preHashXof: true, xofPre: xof.SHAKE128},
	"2.16.840.1.101.3.4.3.42": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHAKE_128f, preHashXof: true, xofPre: xof.SHAKE128},
	"2.16.840.1.101.3.4.3.43": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHAKE_192s, preHashXof: true, xofPre: xof.SHAKE256},
	"2.16.840.1.101.3.4.3.44": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHAKE_192f, preHashXof: true, xofPre: xof.SHAKE256},
	"2.16.840.1.101.3.4.3.45": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHAKE_256s, preHashXof: true, xofPre: xof.SHAKE256},
	"2.16.840.1.101.3.4.3.46": {kind: pqSlhdsaPreHash, slhdsa: slhdsa.SHAKE_256f, preHashXof: true, xofPre: xof.SHAKE256},
	// Stateful hash-based (SP 800-208), the RFC 9708 and RFC 9802
	// algorithm identifiers.
	"1.2.840.113549.1.9.16.3.17": {kind: pqHssLms},
	"1.3.6.1.5.5.7.6.34":         {kind: pqXmss},
	"1.3.6.1.5.5.7.6.35":         {kind: pqXmssmt},
	// The GM/T signature algorithms (GB/T 32918, GM/T 0006).
	"1.2.156.10197.1.501": {kind: pqSM2},
	"1.2.156.10197.1.504": {kind: pqSM3RSA},
}

// pqVerify checks a signature of the routed algorithm against the key of a
// certificate node: the SPKI algorithm OID, key body and parsed public key
// the node read. signed is the TBSCertificate the signature covers,
// exactly the input crypto/x509's CheckSignature takes.
func pqVerify(alg pqSigAlg, n *certNode, signed, signature []byte) error {
	switch alg.kind {
	case pqMldsaPure:
		return pqVerifyMldsa(alg.mldsa, n, signed, signature)
	case pqSlhdsaPure, pqSlhdsaPreHash:
		return pqVerifySlhdsa(alg, n, signed, signature)
	case pqHssLms:
		return pqVerifyHSS(n, signed, signature)
	case pqXmss:
		return pqVerifyXmss(false, n, signed, signature)
	case pqXmssmt:
		return pqVerifyXmss(true, n, signed, signature)
	case pqSM2:
		return pqVerifySM2(n, signed, signature)
	case pqSM3RSA:
		return pqVerifySM3RSA(n, signed, signature)
	}
	return errPQUncheckable
}

// uncheckableKey wraps the key-shape verdicts of the routes in one helper.
func uncheckableKey(got, want int) error {
	return fmt.Errorf("%w: the key body is %d bytes, the algorithm keys are %d", errPQUncheckable, got, want)
}

// mldsaMode is the ML-DSA parameter set an OID names and the signature
// length FIPS 204 Table 2 states for it.
type mldsaMode struct {
	params  mldsa.Parameters
	sigSize int
}

var (
	mldsaMode44 = mldsaMode{mldsa.MLDSA44(), 2420}
	mldsaMode65 = mldsaMode{mldsa.MLDSA65(), 3309}
	mldsaMode87 = mldsaMode{mldsa.MLDSA87(), 4627}
)

// pqVerifyMldsa checks a pure ML-DSA signature with crypto/mldsa.
func pqVerifyMldsa(mode *mldsaMode, n *certNode, signed, signature []byte) error {
	// The parameter set's OID states the exact signature length, so a
	// field of another length is malformed, not undecidable: the same
	// verdict a truncated XMSS signature gets.
	if len(signature) != mode.sigSize {
		return fmt.Errorf("mldsa: the signature field is %d bytes, the parameter set signs %d", len(signature), mode.sigSize)
	}
	pub, ok := n.pub.(*mldsa.PublicKey)
	if !ok {
		var err error
		if pub, err = mldsa.NewPublicKey(mode.params, n.keyBody); err != nil {
			return fmt.Errorf("with %w: %v", errPQUncheckable, err)
		}
	}
	return mldsa.Verify(pub, signed, signature, nil)
}

// pqVerifyHSS checks an HSS/LMS signature: the key body is u32str(L) || the
// top-level LMS public key.
func pqVerifyHSS(n *certNode, signed, signature []byte) error {
	key := n.keyBody
	if len(key) < 28 {
		return errPQUncheckable
	}
	if _, ok := lmsParsePublicKey(key[4:]); !ok {
		return errPQUncheckable
	}
	return lmsVerifyHSS(key, signed, signature)
}

// pqVerifySlhdsa checks a pure or pre-hash SLH-DSA signature with circl.
func pqVerifySlhdsa(alg pqSigAlg, n *certNode, signed, signature []byte) error {
	var pub slhdsa.PublicKey
	pub.ID = alg.slhdsa
	// UnmarshalBinary rejects a key body of any length but two n-byte fields.
	if err := pub.UnmarshalBinary(n.keyBody); err != nil {
		return fmt.Errorf("with %w: %v", errPQUncheckable, err)
	}
	if alg.kind == pqSlhdsaPure {
		if !slhdsa.Verify(&pub, slhdsa.NewMessage(signed), signature, nil) {
			return errSlhdsaFailed
		}
		return nil
	}
	// FIPS 205 section 10.2: M' = 0x01 || len(ctx) || ctx || DER(OID) ||
	// PH(M), the context empty, the PH the parameter name states.
	var pre *slhdsa.PreHash
	var err error
	if alg.preHashXof {
		pre, err = slhdsa.NewPreHashWithXof(alg.xofPre)
	} else {
		pre, err = slhdsa.NewPreHashWithHash(alg.preHash)
	}
	if err != nil {
		return fmt.Errorf("with %w: %v", errPQUncheckable, err)
	}
	if _, err := pre.Write(signed); err != nil {
		return fmt.Errorf("with %w: %v", errPQUncheckable, err)
	}
	msg, err := pre.BuildMessage()
	if err != nil {
		return fmt.Errorf("with %w: %v", errPQUncheckable, err)
	}
	if !slhdsa.Verify(&pub, msg, signature, nil) {
		return errSlhdsaFailed
	}
	return nil
}

// errSlhdsaFailed is the failure verdict of the SLH-DSA routes.
var errSlhdsaFailed = errors.New("slhdsa: signature does not verify")

func pqVerifyXmss(mt bool, n *certNode, signed, signature []byte) error {
	key := n.keyBody
	params := xmssParamsOf(mt, key)
	if params == nil {
		// An unapproved parameter set: no implementation covers it, so the
		// signature cannot be decided (xmss.go).
		return fmt.Errorf("with %w: %w", errPQUncheckable, errXMSSUnsupported)
	}
	if len(key) != 4+2*params.n {
		return uncheckableKey(len(key), 4+2*params.n)
	}
	return xmssVerifySig(mt, key, signed, signature)
}

// oidDERSM3 is the DER encoding of the SM3 OID of GM/T 0006
// (1.2.156.10197.1.401) the DigestInfo carries. TestOIDDERConstants pins it
// to asn1's marshalling.
var oidDERSM3 = []byte{0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x11}

// pqVerifySM2 checks an sm2sign-with-sm3 signature under the default
// distinguishing ID. The certificate does not state the signer's ID, so a
// failed check cannot tell a broken signature from one made under another
// ID, and counts as uncheckable.
func pqVerifySM2(n *certNode, signed, signature []byte) error {
	pub, err := sm2.NewPublicKey(n.keyBody)
	if err != nil {
		// A key body that carries no point of the curve is a key-shape
		// problem, the same bucket the stateful routes put a malformed
		// key body in.
		return fmt.Errorf("with %w: %v", errPQUncheckable, err)
	}
	if !sm2.VerifyASN1WithSM2(pub, nil, signed, signature) {
		return fmt.Errorf("with %w: the signature failed under the default distinguishing ID", errPQUncheckable)
	}
	return nil
}

// pqVerifySM3RSA checks an sm3WithRSAEncryption signature (GM/T 0006): the
// PKCS#1 v1.5 DigestInfo over the SM3 digest. crypto/x509 has no SM3 hash
// to build the prefix with, so the DigestInfo is assembled here and
// verified as a pre-hashed message (a zero crypto.Hash).
func pqVerifySM3RSA(n *certNode, signed, signature []byte) error {
	pub, ok := n.pub.(*rsa.PublicKey)
	if !ok || pub == nil {
		return errPQUncheckable
	}
	digest := sm3.Sum(signed)
	digestInfo := append([]byte{
		0x30, 0x30, // SEQUENCE, 48 bytes
		0x30, 0x0c, // AlgorithmIdentifier, 12 bytes
	}, oidDERSM3...)
	digestInfo = append(digestInfo,
		0x05, 0x00, // NULL parameters
		0x04, 0x20, // OCTET STRING, 32 bytes
	)
	digestInfo = append(digestInfo, digest[:]...)
	return rsa.VerifyPKCS1v15(pub, 0, digestInfo, signature)
}
