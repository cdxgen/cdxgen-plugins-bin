// Calls through a converted function and through functions held in a slice,
// an array, a map, a channel or a package variable.
package main

import (
	"net/http"
	"os/exec"
)

type transform func(string) string

func run(s string)          { _ = exec.Command("sh", "-c", s).Run() }
func id[T any](t T) T       { return t }
func plain(s string) string { return s }

var table = map[string]func(string) string{"a": plain}

// golem:want flow source=http-input sink=command-execution sourceFn=~converted
func converted(_ http.ResponseWriter, r *http.Request) { run(transform(plain)(r.FormValue("a"))) }

// golem:want flow source=http-input sink=command-execution sourceFn=~convertedGeneric
func convertedGeneric(_ http.ResponseWriter, r *http.Request) { run(transform(id)(r.FormValue("a"))) }

// golem:want flow source=http-input sink=command-execution sourceFn=~fromSlice
func fromSlice(_ http.ResponseWriter, r *http.Request) {
	fs := []func(string) string{id[string]}
	run(fs[0](r.FormValue("a")))
}

// golem:want flow source=http-input sink=command-execution sourceFn=~fromAppend
func fromAppend(_ http.ResponseWriter, r *http.Request) {
	var fs []func(string) string
	fs = append(fs, plain)
	for _, f := range fs {
		run(f(r.FormValue("a")))
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~fromMap
func fromMap(_ http.ResponseWriter, r *http.Request) {
	m := map[string]func(string) string{"a": plain}
	run(m["a"](r.FormValue("a")))
}

// golem:want flow source=http-input sink=command-execution sourceFn=~fromChannel
func fromChannel(_ http.ResponseWriter, r *http.Request) {
	c := make(chan func(string) string, 1)
	c <- plain
	run((<-c)(r.FormValue("a")))
}

// golem:want flow source=http-input sink=command-execution sourceFn=~fromGlobal
func fromGlobal(_ http.ResponseWriter, r *http.Request) { run(table["a"](r.FormValue("a"))) }

// golem:want flow source=http-input sink=command-execution sourceFn=~sinkInSlice
func sinkInSlice(_ http.ResponseWriter, r *http.Request) {
	fs := []func(string){run}
	fs[0](r.FormValue("a"))
}

func main() {
	for _, h := range []http.HandlerFunc{converted, convertedGeneric, fromSlice, fromAppend, fromMap, fromChannel, fromGlobal, sinkInSlice} {
		http.HandleFunc("/", h)
	}
}
