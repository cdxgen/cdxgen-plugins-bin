// Package misconf replaces the misconfiguration scanner, which links Helm,
// the Kubernetes client, Terraform, go-getter and OPA. The analyzer and
// artifact options embed ScannerOption; the wrapper leaves it empty.
package misconf

// ScannerOption has the two fields the cache key is computed from.
type ScannerOption struct {
	PolicyPaths []string
	DataPaths   []string
}

// Sort does nothing: the wrapper never fills the option.
func (o *ScannerOption) Sort() {}
