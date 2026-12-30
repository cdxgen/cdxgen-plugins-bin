package analyzer

import (
	"os/exec"
	"strings"
)

// cgoOnlyImports lists the packages outside the standard library that the same
// build contains when cgo is on and that are not loaded, dependencies of such
// packages included. It asks the go command, which selects the files and
// compiles nothing. complete is false when the go command cannot answer.
func (a *Analyzer) cgoOnlyImports(dir string, env []string, options Options) (imports []string, complete bool) {
	overlayPath := ""
	if options.overlay != nil {
		path, cleanup, err := options.overlay.WriteTemp()
		if err != nil {
			return nil, false
		}
		defer cleanup()
		overlayPath = path
	}
	args := append([]string{"list", "-deps"}, buildFlags(options, overlayPath)...)
	if options.Tests {
		args = append(args, "-test")
	}
	args = append(args, "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "--")
	cmd := exec.Command("go", append(args, options.Patterns...)...)
	cmd.Dir = dir
	// Without PWD the go command resolves symbolic links in dir, and the paths
	// of the overlay no longer match.
	cmd.Env = withEnv(withEnv(env, "CGO_ENABLED", "1"), "PWD", dir)
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	found := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		// A package built for a test is listed as "path [other.test]".
		path, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if path != "" && a.packageByPath[path] == nil {
			found[path] = true
		}
	}
	return sortedKeys(found), true
}

// mergeCgoOnlyImports joins the lists of two loads, without the packages that
// either of them loaded.
func mergeCgoOnlyImports(left, right []string, loaded map[string]bool) []string {
	joined := map[string]bool{}
	for _, list := range [][]string{left, right} {
		for _, path := range list {
			if !loaded[path] {
				joined[path] = true
			}
		}
	}
	return sortedKeys(joined)
}
