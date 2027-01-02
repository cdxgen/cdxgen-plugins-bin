// Package result replaces the result filter, which links OPA and the VEX
// parsers. An SBOM scan has no findings to filter; the flag package uses the
// file name as a default and fills FilterOptions in a method the wrapper never
// calls.
package result

import (
	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vex"
)

const DefaultIgnoreFile = ".trivyignore"

type FilterOptions struct {
	Severities         []dbTypes.Severity
	IgnoreStatuses     []dbTypes.Status
	IncludeNonFailures bool
	IgnoreFile         string
	PolicyFile         string
	IgnoreLicenses     []string
	CacheDir           string
	VEXSources         []vex.Source
}
