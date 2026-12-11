package main

// The routed signature verifiers are pinned to real signatures the committed
// testdata/pqc certificates carry, all issued by Bouncy Castle: a
// certificate is written only when its issuer's signature verified with BC,
// so a verdict here is an agreement between two independent
// implementations. The SM2 route is pinned in addition to a fixed-key
// signature BC generated over the GB/T 32918.2-2016 example 1 private key,
// and the XMSS and XMSS^MT routes to the SP 800-208 parameter-set names the
// shared table keys on.

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestSM2GBTVector verifies the fixed-key SM2 signature Bouncy Castle made
// over "message digest" with the GB/T 32918.2-2016 example 1 private key
// (dA = 0x3945...), under the default distinguishing ID.
func TestSM2GBTVector(t *testing.T) {
	pub, _ := hex.DecodeString("042ae157b28045b7cd71982678502c856e97cc89fda5426c23c4b08b2013afa97ef59bd74142528bc1edf2d20d35e6ad46596fbfdf7a884dfac951e907d521aeea")
	sig, _ := hex.DecodeString("3046022100f87b66ab8e3f5a9f19ab57c4dacc0173977aa0e78cc0160e9a174af9a0649a0d022100b1887829ba0f905854cb4030d1a9afedff724dffd6e5b3d00ce24e7414777a50")
	msg := []byte("message digest")
	node := &certNode{keyBody: pub}
	if err := pqVerifySM2(node, msg, sig); err != nil {
		t.Fatalf("the GB/T example key signature does not verify: %v", err)
	}
	// A flipped signature bit and a changed message both fail, and the
	// failure is uncheckable: the signer's distinguishing ID is not stated.
	bad := append([]byte{}, sig...)
	bad[len(bad)-1] ^= 1
	if err := pqVerifySM2(node, msg, bad); !signatureUncheckable(err) {
		t.Fatalf("a flipped signature bit gave %v", err)
	}
	if err := pqVerifySM2(node, []byte("other message"), sig); !signatureUncheckable(err) {
		t.Fatalf("a signature over another message gave %v", err)
	}
	// A point that is not on the curve is a key-shape problem, also
	// uncheckable.
	notCurve := append([]byte{4}, pub[1:]...)
	notCurve[1] ^= 1
	if err := pqVerifySM2(&certNode{keyBody: notCurve}, msg, sig); !signatureUncheckable(err) {
		t.Fatalf("an off-curve point gave %v", err)
	}
}

// TestOIDDERConstants pins the DER OID prefix the SM3-with-RSA route
// assembles against asn1's own encoding.
func TestOIDDERConstants(t *testing.T) {
	for oid, want := range map[string][]byte{
		"1.2.156.10197.1.401": oidDERSM3,
	} {
		oidValue, ok := parseOIDString(oid)
		if !ok {
			t.Fatalf("%s: not parseable", oid)
		}
		got, err := asn1.Marshal(oidValue)
		if err != nil {
			t.Fatalf("%s: %v", oid, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("DER(%s) = %x, want %x", oid, got, want)
		}
	}
}

// TestPostQuantumSignatureRouting pins the routed OID table to the vendored
// crypto-pq-algorithms.json: every routed OID but the GM/T ones names a
// table row of the right family. The GM/T OIDs are absent from the table by
// design.
func TestPostQuantumSignatureRouting(t *testing.T) {
	gm := map[string]bool{"1.2.156.10197.1.501": true, "1.2.156.10197.1.504": true}
	for oid, alg := range pqSigAlgByOID {
		if gm[oid] {
			continue
		}
		name, ok := pqAlgorithmName(oid)
		if !ok {
			t.Errorf("%s routes but the shared table has no row for it", oid)
			continue
		}
		familyOK := false
		switch alg.kind {
		case pqMldsaPure:
			familyOK = containsWord(name, "ML-DSA")
		case pqSlhdsaPure, pqSlhdsaPreHash:
			familyOK = containsWord(name, "SLH-DSA")
		case pqHssLms, pqXmss, pqXmssmt:
			familyOK = name == "HSS-LMS" || name == "XMSS" || name == "XMSSMT"
		}
		if !familyOK {
			t.Errorf("%s routes with kind %v but the table names it %q", oid, alg.kind, name)
		}
	}
	// The pre-hash rows carry their PH, pure rows none.
	if pqSigAlgByOID["2.16.840.1.101.3.4.3.37"].preHash != crypto.SHA512 {
		t.Fatal("HashSLH-DSA-SHA2-192s lost its SHA-512 pre-hash kind")
	}
	if pqSigAlgByOID["2.16.840.1.101.3.4.3.18"].preHash != 0 {
		t.Fatal("pure ML-DSA-65 unexpectedly carries a pre-hash kind")
	}
	// RFC 9881 section 8.3 forbids HashML-DSA in certificates: no route.
	for _, oid := range []string{"2.16.840.1.101.3.4.3.32", "2.16.840.1.101.3.4.3.33", "2.16.840.1.101.3.4.3.34"} {
		if _, ok := pqSigAlgByOID[oid]; ok {
			t.Errorf("%s (HashML-DSA) is routed to a verifier", oid)
		}
	}
}

func containsWord(name, word string) bool {
	return len(name) >= len(word) && bytes.Contains([]byte(name), []byte(word))
}

// TestXMSSParameterSetNames pins the XMSS and XMSS^MT type-code tables to
// the exact parameter-set names the shared table keys on, for all 12 XMSS
// and 32 XMSS^MT rows SP 800-208 approves .
func TestXMSSParameterSetNames(t *testing.T) {
	if len(xmssParamByCode) != 12 || len(xmssmtParamByCode) != 32 {
		t.Fatalf("parameter tables hold %d XMSS and %d XMSS^MT rows", len(xmssParamByCode), len(xmssmtParamByCode))
	}
	for _, mt := range []bool{false, true} {
		table := xmssParamByCode
		if mt {
			table = xmssmtParamByCode
		}
		for code, params := range table {
			key := make([]byte, 4+2*params.n)
			binary.BigEndian.PutUint32(key, code)
			name := xmssParameterSetName(mt, key)
			if name == "" {
				t.Errorf("type code %d (mt %v) has no name", code, mt)
				continue
			}
			if name != params.setName {
				t.Errorf("type code %d (mt %v) names %q, the row says %q", code, mt, name, params.setName)
			}
			if !statefulSetInTable(name) {
				t.Errorf("%q is not a parameter set the shared table keys on", name)
			}
		}
	}
	// An unapproved type code (the RFC 8391 SHA-512 row 4) names nothing.
	unapproved := make([]byte, 68)
	binary.BigEndian.PutUint32(unapproved, 4)
	if name := xmssParameterSetName(false, unapproved); name != "" {
		t.Errorf("the unapproved type code 4 names %q", name)
	}
}

// statefulSetInTable reports whether the shared table lists the stateful
// set name in one of the scheme rows' parameterSets.
func statefulSetInTable(name string) bool {
	table, err := loadPQTable()
	if err != nil {
		return false
	}
	for _, entry := range table {
		if _, ok := entry.ParameterSets[name]; ok {
			return true
		}
	}
	return false
}

// pqMaterialsNamed runs the pipeline over testdata/pqc and returns the
// certificate materials by file name.
func pqMaterialsNamed(t *testing.T) map[string]trustMaterial {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "pqc", "*.pem"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no pqc fixtures: %v", err)
	}
	accumulator := newMaterialAccumulator()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range parseFileMaterials(data, "/"+filepath.Base(path), "generic", nil) {
			accumulator.add(entry.material, entry.location)
		}
	}
	materials := accumulator.resolve()
	if warnings := linkIssuers(materials, accumulator.certs); len(warnings) > 0 {
		t.Fatalf("issuer warnings: %v", warnings)
	}
	byName := map[string]trustMaterial{}
	for _, material := range materials {
		byName[strings.TrimSuffix(filepath.Base(material.Path), ".pem")] = material
	}
	return byName
}

// TestStatefulAndPreHashCertificates checks the committed
// fixtures end to end: the stateful, pre-hash and GM/T roots verify their
// own signatures, the stateful ones name the parameter set their key body
// states, and every leaf links verified. The
// classical control pair rides along.
func TestStatefulAndPreHashCertificates(t *testing.T) {
	got := pqMaterialsNamed(t)
	sha := func(name string) string { return got[name].CertSHA256 }
	for name, want := range map[string]struct {
		key, set, sig string
		selfSigned    bool
		unverified    bool
		issuers       []string
	}{
		"hss-lms-root":            {"HSS-LMS", "LMS_SHA256_M32_H5", "HSS-LMS", true, false, nil},
		"hss-lms-l2-root":         {"HSS-LMS", "LMS_SHA256_M32_H5", "HSS-LMS", true, false, nil},
		"xmss-root":               {"XMSS", "XMSS-SHA2_10_256", "XMSS", true, false, nil},
		"xmssmt-root":             {"XMSSMT", "XMSSMT-SHA2_20/2_256", "XMSSMT", true, false, nil},
		"hashslhdsa-root":         {"HashSLH-DSA-SHA2-128s-SHA256", "", "HashSLH-DSA-SHA2-128s-SHA256", true, false, nil},
		"sm2-root":                {"SM2", "", "SM2withSM3", true, false, nil},
		"sm3rsa-root":             {"RSA-2048", "", "SM3withRSA", true, false, nil},
		"ecdsa-p384-root":         {"ECDSA-P384", "", "ECDSA-SHA384", true, false, nil},
		"hss-lms-mldsa65-leaf":    {"ML-DSA-65", "", "HSS-LMS", false, false, []string{sha("hss-lms-root")}},
		"xmss-mldsa65-leaf":       {"ML-DSA-65", "", "XMSS", false, false, []string{sha("xmss-root")}},
		"xmssmt-mldsa65-leaf":     {"ML-DSA-65", "", "XMSSMT", false, false, []string{sha("xmssmt-root")}},
		"hashslhdsa-mldsa65-leaf": {"ML-DSA-65", "", "HashSLH-DSA-SHA2-128s-SHA256", false, false, []string{sha("hashslhdsa-root")}},
		"ecdsa-p384-mldsa65-leaf": {"ML-DSA-65", "", "ECDSA-SHA384", false, false, []string{sha("ecdsa-p384-root")}},
		"lms-lms-leaf":            {"HSS-LMS", "LMS_SHA256_M32_H5", "HSS-LMS", false, false, []string{sha("hss-lms-root")}},
		"xmss-xmss-leaf":          {"XMSS", "XMSS-SHA2_10_256", "XMSS", false, false, []string{sha("xmss-root")}},
		"xmssmt-xmssmt-leaf":      {"XMSSMT", "XMSSMT-SHA2_20/2_256", "XMSSMT", false, false, []string{sha("xmssmt-root")}},
		"sm2-leaf":                {"SM2", "", "SM2withSM3", false, false, []string{sha("sm2-root")}},
	} {
		m, ok := got[name]
		if !ok {
			t.Fatalf("%s: not found", name)
		}
		if m.KeyName != want.key || m.KeyParameterSet != want.set || m.SignatureAlgorithm != want.sig ||
			*m.SelfSigned != want.selfSigned || m.SelfSignedUnverified != want.unverified ||
			!slices.Equal(m.Issuers, want.issuers) {
			t.Errorf("%s = key %s set %q sig %s selfSigned %v/%v issuers %v",
				name, m.KeyName, m.KeyParameterSet, m.SignatureAlgorithm, *m.SelfSigned, m.SelfSignedUnverified, m.Issuers)
		}
	}
}

// TestStatefulSignatureVerdicts checks the verdict contract of pqverify.go
// on the XMSS fixture: a signature with one flipped auth-path bit is a
// checked failure, a truncated one a malformed failure, and a key that
// names a parameter set SP 800-208 does not approve is uncheckable.
func TestStatefulSignatureVerdicts(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pqc", "xmss-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	node := parseFileMaterials(data, "/xmss-root.pem", "generic", nil)[0].material.node
	alg := pqSigAlgByOID[node.sigOID]
	if err := pqVerify(alg, node, node.tbs, node.signature); err != nil {
		t.Fatalf("the committed signature does not verify: %v", err)
	}
	flipped := append([]byte{}, node.signature...)
	flipped[len(flipped)-1] ^= 1
	err = pqVerify(alg, node, node.tbs, flipped)
	if err == nil || signatureUncheckable(err) {
		t.Fatalf("a flipped auth-path bit gave %v", err)
	}
	err = pqVerify(alg, node, node.tbs, node.signature[:len(node.signature)-1])
	if err == nil || signatureUncheckable(err) {
		t.Fatalf("a truncated signature gave %v", err)
	}
	// Type code 4 (XMSS-SHA2_10_512) is one RFC 8391 defines but SP
	// 800-208 does not approve: uncheckable, not failed.
	badKey := append([]byte{}, node.keyBody...)
	binary.BigEndian.PutUint32(badKey, 4)
	unapproved := &certNode{keyBody: badKey}
	err = pqVerify(alg, unapproved, node.tbs, node.signature)
	if err == nil || !signatureUncheckable(err) {
		t.Fatalf("an unapproved parameter set gave %v", err)
	}
}

// TestHSSMultiLevelVerdicts covers the two-level HSS shape and the
// malformed fields around it, all reachable from a crafted certificate
// through the lenient reader: the committed two-level root verifies
// level by level, a signature whose field ends right after sig[0] is a
// malformed failure rather than an out-of-range panic, a public key
// shorter than its leading type word parses as nothing, and a key body
// too short to carry the L word is uncheckable.
func TestHSSMultiLevelVerdicts(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pqc", "hss-lms-l2-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	node := parseFileMaterials(data, "/hss-lms-l2-root.pem", "generic", nil)[0].material.node
	alg := pqSigAlgByOID[node.sigOID]
	if alg.kind != pqHssLms {
		t.Fatalf("the HSS signature routes with kind %v", alg.kind)
	}
	if err := pqVerify(alg, node, node.tbs, node.signature); err != nil {
		t.Fatalf("the two-level signature does not verify: %v", err)
	}
	// The RFC 8554 section 6.2 field layout: u32str(Nspk) || sig[0] ||
	// pub[1] || sig[1]. A field that ends at the first level's signature
	// boundary is malformed; the reader that produced it is hostile, so
	// this must be an error, never an out-of-range panic.
	key := node.keyBody
	if binary.BigEndian.Uint32(key) != 2 {
		t.Fatalf("the two-level key states L=%d", binary.BigEndian.Uint32(key))
	}
	otsSigLen := 4 + 32*(34+1)
	sigLen := 4 + otsSigLen + 4 + 32*5
	_ = otsSigLen
	cut := append([]byte{}, node.signature[:4+sigLen]...)
	err = pqVerify(alg, node, node.tbs, cut)
	if err == nil || signatureUncheckable(err) {
		t.Fatalf("a two-level signature cut after sig[0] gave %v", err)
	}
	// A public key body shorter than the type word it starts with parses
	// as nothing instead of reading past the end.
	if _, ok := lmsParsePublicKey([]byte{0, 0, 1}); ok {
		t.Fatal("a 3-byte public key parses")
	}
	// A key body too short for the L word is uncheckable, the same
	// verdict the other routes give a malformed key body.
	err = pqVerify(alg, &certNode{keyBody: key[:8]}, node.tbs, node.signature)
	if err == nil || !signatureUncheckable(err) {
		t.Fatalf("a truncated HSS key body gave %v", err)
	}
}

// TestMldsaAndSM2VerdictShapes pins two verdict shapes: an ML-DSA signature
// field of the wrong length is malformed (the OID states the exact length,
// so this is decidable), and an SM2 key body that carries no point of the
// curve is uncheckable (a key-shape problem, like the stateful routes).
func TestMldsaAndSM2VerdictShapes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pqc", "mldsa65-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	node := parseFileMaterials(data, "/mldsa65-root.pem", "generic", nil)[0].material.node
	alg := pqSigAlgByOID[node.sigOID]
	if err := pqVerify(alg, node, node.tbs, node.signature); err != nil {
		t.Fatalf("the committed signature does not verify: %v", err)
	}
	err = pqVerify(alg, node, node.tbs, node.signature[:100])
	if err == nil || signatureUncheckable(err) {
		t.Fatalf("a 100-byte ML-DSA signature gave %v", err)
	}
	// A key body that is not an ML-DSA-65 key, with a lenient node that
	// carries no parsed key: uncheckable.
	err = pqVerify(alg, &certNode{keyBody: make([]byte, 10)}, node.tbs, node.signature)
	if err == nil || !signatureUncheckable(err) {
		t.Fatalf("a 10-byte ML-DSA key body gave %v", err)
	}
	// An SM2 key body with no SM2 point in it: uncheckable, like a
	// malformed HSS or XMSS key body.
	sm2Alg := pqSigAlgByOID["1.2.156.10197.1.501"]
	err = pqVerify(sm2Alg, &certNode{keyBody: make([]byte, 10)}, []byte("m"), []byte("s"))
	if err == nil || !signatureUncheckable(err) {
		t.Fatalf("a 10-byte SM2 key body gave %v", err)
	}
}

// TestHashMLDSASignatureUncheckable pins that a signature naming a HashML-DSA
// OID (RFC 9881 section 8.3 forbids it in certificates) is not verified: the
// check reports the signature as uncheckable, never as verified or invalid.
func TestHashMLDSASignatureUncheckable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pqc", "mldsa65-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	node := parseFileMaterials(data, "/mldsa65-root.pem", "generic", nil)[0].material.node
	for _, oid := range []string{"2.16.840.1.101.3.4.3.32", "2.16.840.1.101.3.4.3.33", "2.16.840.1.101.3.4.3.34"} {
		err := node.check(oid, x509.UnknownSignatureAlgorithm, node.tbs, node.signature)
		if err == nil || !signatureUncheckable(err) {
			t.Errorf("%s: a HashML-DSA signature gave %v", oid, err)
		}
	}
}
