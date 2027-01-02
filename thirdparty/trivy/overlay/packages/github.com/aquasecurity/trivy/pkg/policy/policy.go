// Package policy replaces the client that downloads the checks bundle. The
// flag defaults use its two constants.
package policy

const (
	BundleVersion    = 2
	BundleRepository = "mirror.gcr.io/aquasec/trivy-checks"
)
