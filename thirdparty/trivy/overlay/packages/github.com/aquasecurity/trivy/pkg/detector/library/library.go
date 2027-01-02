// Package library replaces the vulnerability detectors of the language
// packages. They only run when the vulnerability scanner is enabled, which the
// wrapper never does.
package library

import (
	"context"
	"errors"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

func Detect(context.Context, ftypes.LangType, []ftypes.Package) ([]types.DetectedVulnerability, error) {
	return nil, errors.New("vulnerability detection is not supported by trivy-cdxgen")
}
