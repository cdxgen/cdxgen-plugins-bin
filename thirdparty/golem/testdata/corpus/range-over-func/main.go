// A range loop over a function iterator compiles to a call of the iterator
// with a synthesized yield function, so what the iterator yields arrives in
// the loop body as a callback parameter.
package main

import (
	"iter"
	"net/http"
	"os/exec"
)

func run(s string) { _ = exec.Command("sh", "-c", s).Run() }

func values(v string) iter.Seq[string] {
	return func(yield func(string) bool) { yield(v) }
}

func filter(seq iter.Seq[string]) iter.Seq[string] {
	return func(yield func(string) bool) {
		for v := range seq {
			if v != "" && !yield(v) {
				return
			}
		}
	}
}

type list struct{ items []string }

func (l *list) all() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, v := range l.items {
			yield(v)
		}
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~captured
func captured(_ http.ResponseWriter, r *http.Request) {
	seq := func(yield func(string) bool) { yield(r.FormValue("a")) }
	for s := range seq {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~returned
func returned(_ http.ResponseWriter, r *http.Request) {
	for s := range values(r.FormValue("a")) {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~callback
func callback(_ http.ResponseWriter, r *http.Request) {
	each := func(yield func(string) bool) { yield(r.FormValue("a")) }
	each(func(s string) bool { run(s); return true })
}

// golem:want flow source=http-input sink=command-execution sourceFn=~writesOuter
func writesOuter(_ http.ResponseWriter, r *http.Request) {
	out := ""
	for s := range values(r.FormValue("a")) {
		out += s
	}
	run(out)
}

func first(v string) string {
	for s := range values(v) {
		return s
	}
	return ""
}

// golem:want flow source=http-input sink=command-execution sourceFn=~returnsInside
func returnsInside(_ http.ResponseWriter, r *http.Request) {
	run(first(r.FormValue("a")))
}

// The body reads a tainted variable it captured, whatever is yielded.
//
// golem:want flow source=http-input sink=command-execution sourceFn=~capturedSink
func capturedSink(_ http.ResponseWriter, r *http.Request) {
	cmd := r.FormValue("a")
	for range values("x") {
		run(cmd)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~adapted
func adapted(_ http.ResponseWriter, r *http.Request) {
	for s := range filter(values(r.FormValue("a"))) {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~nested
func nested(_ http.ResponseWriter, r *http.Request) {
	for a := range values(r.FormValue("a")) {
		for b := range values("-c") {
			run(a + b)
		}
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~method
func method(_ http.ResponseWriter, r *http.Request) {
	l := &list{items: []string{r.FormValue("a")}}
	for v := range l.all() {
		run(v)
	}
}

func main() {
	for _, h := range []http.HandlerFunc{captured, returned, callback, writesOuter, returnsInside, capturedSink, adapted, nested, method} {
		http.HandleFunc("/", h)
	}
}
