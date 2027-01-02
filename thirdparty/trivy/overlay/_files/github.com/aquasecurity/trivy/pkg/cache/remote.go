package cache

import "net/http"

// RemoteOptions is filled by a method of the flag package that the wrapper
// never calls. The cache of a Trivy server, which links twirp and protobuf, is
// left out; the wrapper rejects --server before scanning.
type RemoteOptions struct {
	ServerAddr    string
	CustomHeaders http.Header
	PathPrefix    string
}
