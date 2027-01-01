// Package plugin replaces the plugin manager. The flag package uses it for
// `--output plugin=...`, which the wrapper rejects before scanning.
package plugin

import (
	"context"
	"errors"
	"io"
)

type Options struct {
	Args  []string
	Stdin io.Reader
}

type Wait func() error

func Start(context.Context, string, Options) (Wait, error) {
	return nil, errors.New("output plugins are not supported by trivy-cdxgen")
}
