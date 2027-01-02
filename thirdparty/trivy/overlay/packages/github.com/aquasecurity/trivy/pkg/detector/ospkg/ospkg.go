// Package ospkg replaces the vulnerability detectors of the OS packages, which
// link the trivy-db sources. The OS package scanner only creates a detector
// when the vulnerability scanner is enabled, which the wrapper never does.
//
// The detectors also link github.com/cheggaaa/pb, whose text/template progress
// bar makes the Go linker keep every exported method of every reachable type.
package ospkg

import (
	"context"
	"errors"

	"github.com/aquasecurity/trivy/pkg/types"
)

var ErrUnsupportedOS = errors.New("unsupported os")

var errNotLinked = errors.New("vulnerability detection is not supported by trivy-cdxgen")

type (
	Option   func()
	Detector struct{}
)

func NewDetector(types.ScanTarget, ...Option) (*Detector, error) { return nil, errNotLinked }

func (d *Detector) Detect(context.Context) ([]types.DetectedVulnerability, bool, error) {
	return nil, false, errNotLinked
}
