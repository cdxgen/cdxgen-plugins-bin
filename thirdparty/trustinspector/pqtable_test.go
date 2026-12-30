package main

// The vendored post-quantum table is checked, not trusted: it must parse,
// keep the names the report contract has always used, stay in step with its
// checksum, and carry the RFC 9881 certificate prohibition the parse issue
// is built from. The cdxgen repository pins the same digest against its own
// data/crypto-pq-algorithms.json, which is where the copy comes from.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustPQTable(t *testing.T) map[string]pqTableEntry {
	t.Helper()
	table, err := loadPQTable()
	if err != nil {
		t.Fatalf("the vendored PQ table does not parse: %v", err)
	}
	return table
}

func TestPQTableCoversTheRegisteredSets(t *testing.T) {
	table := mustPQTable(t)
	if len(table) != 54 {
		t.Fatalf("the table holds %d entries, expected 54 (18 pure sets, 3 HashML-DSA, 12 HashSLH-DSA, 18 composite, 3 stateful hash-based schemes)", len(table))
	}
	// The names the report contract has always used (PLAN section 2.5); a
	// re-vendor that changes one of these breaks every consumer at once.
	for oid, name := range map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
		"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
		"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
	} {
		got, ok := pqAlgorithmName(oid)
		if !ok || got != name {
			t.Errorf("pqAlgorithmName(%s) = %q, %v; want %q", oid, got, ok, name)
		}
	}
	// The stateful hash-based schemes of RFC 9708 and RFC 9802 name their
	// certificates' key algorithm the same one voice the other rows use.
	for oid, name := range map[string]string{
		"1.2.840.113549.1.9.16.3.17": "HSS-LMS",
		"1.3.6.1.5.5.7.6.34":         "XMSS",
		"1.3.6.1.5.5.7.6.35":         "XMSSMT",
	} {
		got, ok := pqAlgorithmName(oid)
		if !ok || got != name {
			t.Errorf("pqAlgorithmName(%s) = %q, %v; want %q", oid, got, ok, name)
		}
	}
	// Every entry identifies an algorithm; the pure sets carry the fields
	// cdxgen's invariant checker asserts. The stateful hash-based schemes
	// (HSS-LMS, XMSS, XMSSMT) carry no parameter set of their own: their
	// OID names the scheme and the signature names the set, so they list
	// the SP 800-208 approved sets instead. SP 800-208 assigns no NIST
	// category to these schemes at all; NIST IR 8547 (final) Table 3 gives
	// one to each set's hash function, so the sets carry a level and the
	// rows carry none.
	for oid, entry := range table {
		if entry.OID != oid || entry.Name == "" {
			t.Errorf("entry %s has no OID or no name: %#v", oid, entry)
		}
		switch entry.Kind {
		case "pq":
			if len(entry.ParameterSets) > 0 {
				if entry.NISTQuantumSecurityLevel != 0 {
					t.Errorf("pq scheme entry %s (%s) states a level, which SP 800-208 assigns to no stateful scheme", oid, entry.Name)
				}
				if entry.Family == "" || entry.Primitive == "" {
					t.Errorf("pq scheme entry %s (%s) misses family or primitive", oid, entry.Name)
				}
				continue
			}
			if entry.Family == "" || entry.Primitive == "" || entry.ParameterSet == "" || entry.NISTQuantumSecurityLevel == 0 {
				t.Errorf("pq entry %s (%s) misses family, primitive, parameter set or level", oid, entry.Name)
			}
		case "pq-hash":
			if entry.ParameterSet == "" || entry.NISTQuantumSecurityLevel == 0 {
				t.Errorf("pq-hash entry %s (%s) misses parameter set or level", oid, entry.Name)
			}
		case "composite":
			if !strings.HasPrefix(entry.Name, "MLDSA") {
				t.Errorf("composite entry %s is named %q, want an RFC 10073 MLDSA name", oid, entry.Name)
			}
		default:
			t.Errorf("entry %s has unknown kind %q", oid, entry.Kind)
		}
	}
	// The stateful sets carry the facts SP 800-208 states plus the NIST IR
	// 8547 category of their hash function: the hash function, the output
	// size, the tree height (and layers), the LM-OTS Winternitz parameter,
	// and the security strength in bits sections 1 and 3 target.
	levelsByHash := map[string]int{
		"SHA-256/192":  3,
		"SHAKE256/192": 3,
		"SHA-256":      5,
		"SHAKE256/256": 5,
	}
	for oid, row := range table {
		if row.Family != "LMS" && row.Family != "XMSS" {
			continue
		}
		if row.NISTQuantumSecurityLevel != 0 {
			t.Errorf("stateful scheme row %s (%s) states a level, which no source assigns to the scheme", oid, row.Name)
		}
		for set, facts := range row.ParameterSets {
			want, ok := levelsByHash[facts.HashFunction]
			if !ok {
				t.Errorf("%s set %s names the hash function %q, which NIST IR 8547 does not place", row.Name, set, facts.HashFunction)
				continue
			}
			if facts.NISTQuantumSecurityLevel != want {
				t.Errorf("%s set %s carries level %d, want %d for %s (NIST IR 8547 Table 3)", row.Name, set, facts.NISTQuantumSecurityLevel, want, facts.HashFunction)
			}
		}
	}
	hss := table["1.2.840.113549.1.9.16.3.17"]
	if len(hss.ParameterSets) != 36 {
		t.Errorf("the HSS-LMS row lists %d sets, expected the 20 LMS and 16 LM-OTS sets of SP 800-208", len(hss.ParameterSets))
	}
	lmsSet := hss.ParameterSets["LMS_SHA256_M32_H10"]
	if lmsSet.HashFunction != "SHA-256" || lmsSet.OutputBytes != 32 || lmsSet.TreeHeight != 10 || lmsSet.SecurityStrengthBits != 256 || lmsSet.NISTQuantumSecurityLevel != 5 {
		t.Errorf("LMS_SHA256_M32_H10 = %#v, want the SP 800-208 facts and the IR 8547 category 5", lmsSet)
	}
	n24Set := hss.ParameterSets["LMS_SHA256_M24_H10"]
	if n24Set.NISTQuantumSecurityLevel != 3 {
		t.Errorf("LMS_SHA256_M24_H10 carries level %d, want 3 for a SHA-256/192 set (NIST IR 8547 Table 3)", n24Set.NISTQuantumSecurityLevel)
	}
	lmOtsSet := hss.ParameterSets["LMOTS_SHA256_N32_W8"]
	if lmOtsSet.WinternitzParameter != 8 || lmOtsSet.SecurityStrengthBits != 256 {
		t.Errorf("LMOTS_SHA256_N32_W8 = %#v, want the SP 800-208 facts", lmOtsSet)
	}
	xmssSet := table["1.3.6.1.5.5.7.6.34"].ParameterSets["XMSS-SHA2_10_256"]
	if xmssSet.TreeHeight != 10 || xmssSet.SecurityStrengthBits != 256 {
		t.Errorf("XMSS-SHA2_10_256 = %#v, want the SP 800-208 facts", xmssSet)
	}
	xmssmtSet := table["1.3.6.1.5.5.7.6.35"].ParameterSets["XMSSMT-SHA2_20/2_256"]
	if xmssmtSet.TreeLayers != 2 || xmssmtSet.SecurityStrengthBits != 256 {
		t.Errorf("XMSSMT-SHA2_20/2_256 = %#v, want the SP 800-208 facts", xmssmtSet)
	}
}

func TestPQTableMatchesItsChecksum(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("pqtable", "checksums.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bytes.ReplaceAll(pqTableJSON, []byte("\r\n"), []byte("\n")))
	if got := hex.EncodeToString(sum[:]); got != strings.TrimSpace(string(want)) {
		t.Fatalf("pqtable/crypto-pq-algorithms.json hashes to %s, checksums.sha256 says %s; re-vendor the file from cdxgen", got, strings.TrimSpace(string(want)))
	}
}

func TestHashMLDSAKeysForbiddenInCertificates(t *testing.T) {
	forbidden := []string{
		"2.16.840.1.101.3.4.3.32",
		"2.16.840.1.101.3.4.3.33",
		"2.16.840.1.101.3.4.3.34",
	}
	for _, oid := range forbidden {
		if !pqAlgorithmForbiddenInCertificates(oid) {
			t.Errorf("%s should be forbidden in certificates (RFC 9881 section 8.3)", oid)
		}
	}
	allowed := []string{
		"2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19",
		"2.16.840.1.101.3.4.3.20", "2.16.840.1.101.3.4.3.35", "2.16.840.1.101.3.4.3.46",
		"2.16.840.1.101.3.4.4.2", "1.2.840.113549.1.1.1",
	}
	for _, oid := range allowed {
		if pqAlgorithmForbiddenInCertificates(oid) {
			t.Errorf("%s should be allowed in certificates", oid)
		}
	}
}

// A certificate whose SPKI carries a HashML-DSA OID gets the parse issue
// hash-ml-dsa-key-in-certificate. OpenSSL 3.5 cannot issue such a key, so
// the DER of the ML-DSA-44 fixture is patched in place: the SPKI algorithm
// OID's last byte, .17 (ML-DSA-44) to .32 (HashML-DSA-44-SHA512), which is
// the same encoding length and leaves the signature OID alone.
func TestHashMLDSAKeyInCertificateIsReported(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pqc", "mldsa44-int.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("mldsa44-int.pem holds no PEM block")
	}
	mlDsa44 := []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11}
	hashMLDsa44 := []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x20}
	if !bytes.Contains(block.Bytes, mlDsa44) {
		t.Fatal("the fixture does not carry the ML-DSA-44 SPKI OID")
	}
	if bytes.Contains(block.Bytes, hashMLDsa44) {
		t.Fatal("the fixture already carries the HashML-DSA-44 OID")
	}
	patched := bytes.ReplaceAll(block.Bytes, mlDsa44, hashMLDsa44)
	cert, err := x509.ParseCertificate(patched)
	if err != nil {
		t.Fatalf("the patched certificate does not parse: %v", err)
	}
	material := buildCertificateFields(cert)
	if material.KeyAlgorithmOid != "2.16.840.1.101.3.4.3.32" {
		t.Fatalf("key algorithm OID = %s, want the HashML-DSA-44 OID", material.KeyAlgorithmOid)
	}
	if name, ok := pqAlgorithmName(material.KeyAlgorithmOid); !ok || name != "HashML-DSA-44-SHA512" {
		t.Fatalf("pqAlgorithmName = %q, %v; want HashML-DSA-44-SHA512", name, ok)
	}
	if len(material.ParseIssues) != 1 || material.ParseIssues[0] != "hash-ml-dsa-key-in-certificate" {
		t.Fatalf("parseIssues = %v, want [hash-ml-dsa-key-in-certificate]", material.ParseIssues)
	}
	// The issue is in the report, next to the one of a damaged key.
	if got, _ := issuesOf(t, patched); got != issueHashMLDSAKey {
		t.Fatalf("reported parseIssues = %q, want %q", got, issueHashMLDSAKey)
	}
	// The unpatched certificate carries no issue.
	original, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(buildCertificateFields(original).ParseIssues) != 0 {
		t.Fatal("the plain ML-DSA-44 certificate must not carry parse issues")
	}
}
