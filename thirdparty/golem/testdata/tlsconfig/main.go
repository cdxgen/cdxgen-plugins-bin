//go:debug tlsmlkem=0

// Package main exercises the crypto/tls.Config fields a post-quantum review
// reads: an explicit group list that turns the hybrid default off, a legacy
// minimum version, the assignment form, and a version chosen at runtime.
package main

import (
	"crypto/tls"
	"fmt"

	"example.com/golem/tlsdep"
)

// requestConfig carries a MinVersion field that must not be read: only the
// crypto/tls.Config fields are configuration sites.
type requestConfig struct {
	MinVersion uint16
}

func listener() *tls.Config {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		CipherSuites:     []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_AES_128_GCM_SHA256},
	}
	return cfg
}

func hardened() *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: 0x0304,
	}
	return cfg
}

func reset() *tls.Config {
	// Zero counts as the package default, not as a configured version.
	cfg := &tls.Config{MinVersion: 0}
	return cfg
}

func runtimeGroups(host string) []tls.CurveID {
	if host == "legacy" {
		return []tls.CurveID{tls.X25519}
	}
	return nil
}

// fromSetting sets a version from a value chosen at runtime, which must be
// reported as unknown, never guessed from a name.
func fromSetting(maxVersion uint16) *tls.Config {
	cfg := &tls.Config{MaxVersion: maxVersion}
	return cfg
}

func assigned(host string) *tls.Config {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS11
	cfg.CurvePreferences = runtimeGroups(host)
	return cfg
}

func otherType() {
	var cfg requestConfig
	cfg.MinVersion = tls.VersionTLS11
	fmt.Println(cfg)
}

func main() {
	fmt.Println(listener(), hardened(), reset(), fromSetting(0x0303), assigned("legacy"))
	otherType()
	fmt.Println(tlsdep.Name, legacyCeiling())
}

// legacyCeiling allows SSL 3.0 at the bottom and caps the top at TLS 1.1,
// so both fields let only deprecated versions through.
func legacyCeiling() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionSSL30,
		MaxVersion: tls.VersionTLS11,
	}
}
