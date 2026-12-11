package main

// The post-quantum algorithm table, vendored from cdxgen's
// data/crypto-pq-algorithms.json so one table backs every producer (issue
// 4930). The vendored copy is byte-identical to the cdxgen file apart from
// checkout line endings; pqtable/checksums.sha256 pins its digest and the
// cdxgen test of the same name pins the source, so the two cannot drift.
// Names, families, primitives, parameter sets and NIST categories: RFC 9881
// (ML-DSA, FIPS 204), RFC 9909 (SLH-DSA, FIPS 205), RFC 9935 (ML-KEM,
// FIPS 203), RFC 10073 (composite ML-DSA).

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed pqtable/crypto-pq-algorithms.json
var pqTableJSON []byte

// pqTableEntry is one row of the shared table. The fields the report needs
// are the name (KeyAlgorithmOid's display name) and the certificate
// prohibition (RFC 9881 section 8.3); the rest travel so the file stays
// byte-identical to the cdxgen source.
type pqTableEntry struct {
	OID                      string `json:"oid"`
	Name                     string `json:"name"`
	Kind                     string `json:"kind"`
	Family                   string `json:"family"`
	Primitive                string `json:"primitive"`
	ParameterSet             string `json:"parameterSet"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
	Standard                 string `json:"standard"`
	X509SpkiForbidden        bool   `json:"x509SpkiForbidden"`
	// ParameterSets carries the sets the stateful hash-based schemes
	// (HSS-LMS, XMSS, XMSSMT) list: their OID names the scheme and the
	// signature names the set, so the row keeps every set SP 800-208
	// approves, the LM-OTS sets included. SP 800-208 itself assigns no NIST
	// category to these schemes; NIST IR 8547 (final) Table 3 does, by hash
	// function, so the sets carry a level and the rows still carry none.
	ParameterSets map[string]pqParameterSet `json:"parameterSets"`
}

// pqParameterSet is one entry of a scheme row's parameterSets map: the
// facts SP 800-208 states about a set. SecurityStrengthBits is the
// strength in bits the publication targets for the set (sections 1 and 3:
// the approved sets use 192- or 256-bit outputs and that length is the
// targeted security strength). NISTQuantumSecurityLevel is the category
// NIST IR 8547 (final) Table 3 gives the set's hash function: 3 for the
// SHA-256/192 and SHAKE256/192 sets, 5 for the SHA-256 and SHAKE256/256
// ones. The scheme rows carry none: their OID alone names no set, and the
// category is a fact about a set.
type pqParameterSet struct {
	HashFunction             string `json:"hashFunction,omitempty"`
	OutputBytes              int    `json:"outputBytes,omitempty"`
	TreeHeight               int    `json:"treeHeight,omitempty"`
	TreeLayers               int    `json:"treeLayers,omitempty"`
	WinternitzParameter      int    `json:"winternitzParameter,omitempty"`
	SecurityStrengthBits     int    `json:"securityStrengthBits,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel,omitempty"`
}

var (
	pqTableOnce   sync.Once
	pqTableByOID  map[string]pqTableEntry
	pqTableLookup error
)

func loadPQTable() (map[string]pqTableEntry, error) {
	pqTableOnce.Do(func() {
		var table struct {
			Algorithms []pqTableEntry `json:"algorithms"`
		}
		if err := json.Unmarshal(pqTableJSON, &table); err != nil {
			pqTableLookup = fmt.Errorf("parsing the vendored crypto-pq-algorithms.json: %w", err)
			return
		}
		byOID := make(map[string]pqTableEntry, len(table.Algorithms))
		for _, entry := range table.Algorithms {
			byOID[entry.OID] = entry
		}
		pqTableByOID = byOID
	})
	return pqTableByOID, pqTableLookup
}

// pqAlgorithmName is the post-quantum name for its OID, from the shared
// table. The signature stays the one certs.go has always called.
func pqAlgorithmName(oid string) (string, bool) {
	table, err := loadPQTable()
	if err != nil {
		return "", false
	}
	entry, ok := table[oid]
	return entry.Name, ok
}

// pqAlgorithmForbiddenInCertificates reports the key forms RFC 9881 section
// 8.3 forbids in X.509 certificates (HashML-DSA). A certificate carrying one
// is reported with the parse issue hash-ml-dsa-key-in-certificate, not
// dropped: the report states facts.
func pqAlgorithmForbiddenInCertificates(oid string) bool {
	table, err := loadPQTable()
	if err != nil {
		return false
	}
	return table[oid].X509SpkiForbidden
}
