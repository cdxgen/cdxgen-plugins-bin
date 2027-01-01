// Package toml replaces the TOML codec of viper. The wrapper always reads its
// config file as YAML.
package toml

import "errors"

type Codec struct{}

func (Codec) Encode(map[string]any) ([]byte, error) { return nil, errNotLinked }
func (Codec) Decode([]byte, map[string]any) error   { return errNotLinked }

var errNotLinked = errors.New("TOML config files are not supported by trivy-cdxgen")
