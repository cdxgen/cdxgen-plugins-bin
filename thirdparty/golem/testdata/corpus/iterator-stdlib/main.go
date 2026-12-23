// The standard library's iterator functions, through the model packs.
package main

import (
	"iter"
	"maps"
	"net/http"
	"os/exec"
	"slices"
	"strings"
)

func run(s string) { _ = exec.Command("sh", "-c", s).Run() }

// golem:want flow source=http-input sink=command-execution sourceFn=~sliceValues
func sliceValues(_ http.ResponseWriter, r *http.Request) {
	for s := range slices.Values([]string{r.FormValue("a")}) {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~sliceAll
func sliceAll(_ http.ResponseWriter, r *http.Request) {
	for _, s := range slices.All([]string{r.FormValue("a")}) {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~mapValues
func mapValues(_ http.ResponseWriter, r *http.Request) {
	m := map[string]string{"k": r.FormValue("a")}
	for s := range maps.Values(m) {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~collected
func collected(_ http.ResponseWriter, r *http.Request) {
	run(slices.Collect(slices.Values([]string{r.FormValue("a")}))[0])
}

// golem:want flow source=http-input sink=command-execution sourceFn=~split
func split(_ http.ResponseWriter, r *http.Request) {
	for s := range strings.SplitSeq(r.FormValue("a"), ",") {
		run(s)
	}
}

// golem:want flow source=http-input sink=command-execution sourceFn=~pulled
func pulled(_ http.ResponseWriter, r *http.Request) {
	next, stop := iter.Pull(slices.Values([]string{r.FormValue("a")}))
	defer stop()
	s, _ := next()
	run(s)
}

// golem:want-not flow source=http-input sink=command-execution sourceFn=~clean
func clean(_ http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("a")
	for s := range slices.Values([]string{"ls"}) {
		run(s)
	}
}

func main() {
	for _, h := range []http.HandlerFunc{sliceValues, sliceAll, mapValues, collected, split, pulled, clean} {
		http.HandleFunc("/", h)
	}
}
