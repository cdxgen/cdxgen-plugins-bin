// Function values through which no taint reaches the command: the yielded
// value is a constant, the callback ignores its argument, the stored function
// drops its input, only the other container holds the passthrough, and the
// loop body sanitizes before the sink.
//
// golem:want-not flow source=http-input sink=command-execution
// golem:want-not flow source=http-input sink=filesystem
package main

import (
	"iter"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

type transform func(string) string

func run(s string)          { _ = exec.Command("sh", "-c", s).Run() }
func plain(s string) string { return s }
func drop(string) string    { return "ls" }

func constant(_ string) iter.Seq[string] {
	return func(yield func(string) bool) { yield("ls") }
}

func each(v string, f func(string)) { f(v) }

func yieldsConstant(_ http.ResponseWriter, r *http.Request) {
	for s := range constant(r.FormValue("a")) {
		run(s)
	}
}

func capturesButYieldsConstant(_ http.ResponseWriter, r *http.Request) {
	v := r.FormValue("a")
	seq := func(yield func(string) bool) { _ = v; yield("ls") }
	for s := range seq {
		run(s)
	}
}

func callbackIgnores(_ http.ResponseWriter, r *http.Request) {
	each(r.FormValue("a"), func(string) { run("ls") })
}

func dropsInSlice(_ http.ResponseWriter, r *http.Request) {
	fs := []func(string) string{drop}
	run(fs[0](r.FormValue("a")))
}

func dropsConverted(_ http.ResponseWriter, r *http.Request) { run(transform(drop)(r.FormValue("a"))) }

func dropsInChannel(_ http.ResponseWriter, r *http.Request) {
	c := make(chan func(string) string, 1)
	c <- drop
	run((<-c)(r.FormValue("a")))
}

func dropsInMap(_ http.ResponseWriter, r *http.Request) {
	m := map[string]func(string) string{"a": drop}
	run(m["a"](r.FormValue("a")))
}

// Another container of the same function type holds the passthrough.
func otherContainer(_ http.ResponseWriter, r *http.Request) {
	other := []func(string) string{plain}
	_ = other[0]("ls")
	mine := []func(string) string{drop}
	run(mine[0](r.FormValue("a")))
}

func sanitizedInBody(_ http.ResponseWriter, r *http.Request) {
	seq := func(yield func(string) bool) { yield(r.FormValue("a")) }
	for s := range seq {
		_, _ = os.ReadFile(filepath.Base(s))
	}
}

func main() {
	for _, h := range []http.HandlerFunc{yieldsConstant, capturesButYieldsConstant, callbackIgnores, dropsInSlice, dropsConverted, dropsInChannel, dropsInMap, otherContainer, sanitizedInBody} {
		http.HandleFunc("/", h)
	}
}
