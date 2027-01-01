// Package db replaces the downloader of the vulnerability database, which
// links bbolt, an OCI client and, through trivy-db, a test mock library. The
// flag defaults use these values.
package db

const (
	SchemaVersion         = 2
	DefaultGCRRepository  = "mirror.gcr.io/aquasec/trivy-db:2"
	DefaultGHCRRepository = "ghcr.io/aquasecurity/trivy-db:2"
)
