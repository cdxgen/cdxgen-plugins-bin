// Package rego replaces the rego engine, which links OPA. The flag defaults
// and the scan service use one constant and one helper of it.
package rego

const DefaultAllowedRegoErrors = 10

// IsBuiltinNamespace is only called for misconfiguration results, which an
// SBOM scan does not have.
func IsBuiltinNamespace(string) bool {
	panic("trivy-cdxgen: the rego engine is not linked")
}
