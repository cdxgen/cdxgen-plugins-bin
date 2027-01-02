// Package crypto replaces the catalog of cryptographic algorithms. It is only
// used when the crypto scanner is enabled, which the wrapper never does.
package crypto

import ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"

func AssessStrength([]ftypes.CryptoAsset) {
	panic("trivy-cdxgen: the crypto scanner is not linked")
}
