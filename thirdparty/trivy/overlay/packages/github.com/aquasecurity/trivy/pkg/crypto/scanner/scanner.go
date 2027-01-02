// Package scanner replaces the checks of cryptographic assets. They only run
// when the crypto scanner is enabled, which the wrapper never does.
package scanner

import (
	"time"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

func Scan([]ftypes.CryptoAsset, time.Time) []types.CryptoFinding {
	panic("trivy-cdxgen: the crypto scanner is not linked")
}
