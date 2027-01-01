// Package upstream holds tests that compare the values in overlay/packages
// with the Trivy packages they stand in for. It builds only against unpatched
// Trivy, so `make test` runs it in the plain `go test ./...` pass and leaves it
// out of the patched one.
package upstream
