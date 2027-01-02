// Package client replaces the client of a Trivy server, which links twirp and
// protobuf. The flag package fills ServiceOption in a method the wrapper never
// calls; the wrapper rejects --server before scanning.
package client

import "net/http"

type ServiceOption struct {
	RemoteURL     string
	CustomHeaders http.Header
	PathPrefix    string
}
