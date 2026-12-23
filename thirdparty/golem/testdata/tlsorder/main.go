// Package main writes tls.Config fields in orders that decide which values the
// program can use. A line that ends in "// want:" lists the properties golem
// must report at it; "// none" lines must report nothing.
package main

import (
	"crypto/tls"
	"net/http"
	"os"
)

func overwritten() *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS10} // none
	c.MinVersion = tls.VersionTLS13                // want: minVersion=1.3
	return c
}

func onePath(old bool) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13} // want: minVersion=1.3
	if old {
		c.MinVersion = tls.VersionTLS10 // want: minVersion=1.0
	}
	return c
}

func bothPaths(old bool) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS10} // none
	if old {
		c.MinVersion = tls.VersionTLS12 // want: minVersion=1.2
	} else {
		c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	}
	return c
}

func otherFieldsStay() *tls.Config {
	c := &tls.Config{ // want: maxVersion=1.3
		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS13,
	}
	c.MinVersion = tls.VersionTLS12 // want: minVersion=1.2
	return c
}

func allFields() *tls.Config {
	c := &tls.Config{ // none
		MaxVersion:       tls.VersionTLS11,
		CipherSuites:     []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	c.MaxVersion = tls.VersionTLS13                                      // want: maxVersion=1.3
	c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384} // want: cipherSuites=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}               // want: curvePreferences=X25519MLKEM768
	return c
}

func withNew() *tls.Config {
	c := new(tls.Config)
	c.MinVersion = tls.VersionTLS10 // none
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return c
}

func variable() *tls.Config {
	var c tls.Config
	c.MinVersion = tls.VersionTLS10 // none
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return &c
}

func transport() *http.Client {
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}} // none
	t.TLSClientConfig.MinVersion = tls.VersionTLS13                                  // want: minVersion=1.3
	return &http.Client{Transport: t}
}

func transportUsed() {
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}} // want: minVersion=1.0
	use(&http.Client{Transport: t})
	t.TLSClientConfig.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
}

func clone() *tls.Config {
	base := &tls.Config{MinVersion: tls.VersionTLS10} // none
	c := base.Clone()
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return c
}

func cloneKeepsOriginal() (*tls.Config, *tls.Config) {
	base := &tls.Config{MinVersion: tls.VersionTLS10} // want: minVersion=1.0
	c := base.Clone()
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return base, c
}

func cloneUnchanged() *tls.Config {
	base := &tls.Config{MinVersion: tls.VersionTLS10} // want: minVersion=1.0
	return base.Clone()
}

func cloneOfParameter(base *tls.Config) *tls.Config {
	base.MinVersion = tls.VersionTLS11 // want: minVersion=1.1
	c := base.Clone()
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return c
}

func parameter(c *tls.Config) {
	c.MinVersion = tls.VersionTLS10 // none
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
}

func usedBetween() *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS10} // want: minVersion=1.0
	use(c)
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return c
}

func readBetween() *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS10} // want: minVersion=1.0
	println(c.MinVersion)
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return c
}

func captured() *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS10} // want: minVersion=1.0
	f := func() { use(c) }
	f()
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return c
}

func goroutine() {
	c := &tls.Config{MinVersion: tls.VersionTLS10} // want: minVersion=1.0
	go use(c)
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
}

var global *tls.Config

func published() {
	c := new(tls.Config)
	global = c
	c.MinVersion = tls.VersionTLS10 // want: minVersion=1.0
	println()
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
}

func alias(other bool) *tls.Config {
	a, b := &tls.Config{MinVersion: tls.VersionTLS10}, &tls.Config{} // want: minVersion=1.0
	c := a
	if other {
		c = b
	}
	c.MinVersion = tls.VersionTLS13 // want: minVersion=1.3
	return a
}

func loop() *tls.Config {
	var last *tls.Config
	for range os.Args {
		c := &tls.Config{MinVersion: tls.VersionTLS10} // none
		c.MinVersion = tls.VersionTLS12                // want: minVersion=1.2
		last = c
	}
	return last
}

func use(any) {}

func main() {
	overwritten()
	onePath(true)
	bothPaths(true)
	otherFieldsStay()
	allFields()
	withNew()
	variable()
	transport()
	transportUsed()
	clone()
	cloneKeepsOriginal()
	cloneUnchanged()
	cloneOfParameter(nil)
	parameter(nil)
	usedBetween()
	readBetween()
	captured()
	goroutine()
	published()
	alias(true)
	loop()
}
