// Package spec replaces the compliance specifications, which link the
// embedded checks and go-cty. The wrapper does not register --compliance, so
// the specification is always empty.
package spec

import (
	"errors"

	"github.com/aquasecurity/trivy/pkg/types"
)

// ComplianceSpec has the one field the option checks read.
type ComplianceSpec struct {
	Spec struct{ ID string }
}

func (cs *ComplianceSpec) Scanners() (types.Scanners, error) {
	return nil, errors.New("compliance reports are not supported by trivy-cdxgen")
}

func GetComplianceSpec(specNameOrPath, _ string) (ComplianceSpec, error) {
	if specNameOrPath != "" {
		return ComplianceSpec{}, errors.New("compliance reports are not supported by trivy-cdxgen")
	}
	return ComplianceSpec{}, nil
}
