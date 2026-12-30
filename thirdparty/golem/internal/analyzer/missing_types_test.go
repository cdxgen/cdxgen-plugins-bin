package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

// A module that is not in the module cache leaves its types invalid in every
// package that meets them through a dependency, where the type checker reports
// no error. The analysis must leave those bodies out and keep the others: the
// SSA builder used to panic on them and no report was written.
func TestAnalyzeWithoutAModuleThatADependencyTakesItsTypesFrom(t *testing.T) {
	const lib = `package lib

import "example.com/gone"

type Alias = gone.Thing

type Holder struct {
	Name string
	Lost gone.Thing
}

func Make() gone.Thing { return gone.Thing{} }
func Take(value gone.Thing) {}
func TakeAll(values ...*gone.Thing) {}
func Name() string { return "lib" }
`
	uses := map[string]string{
		"selector on a value":    `func Use() { println(lib.Make().Value) }`,
		"selector on a field":    `func Use(h lib.Holder) { println(h.Lost.Value) }`,
		"field read":             `func Use(h lib.Holder) { lost := h.Lost; println(lost) }`,
		"argument":               `func Use(value any) { lib.Take(value) }`,
		"variadic argument":      `func Use(value any) { lib.TakeAll(value) }`,
		"field in a literal":     `func Use(value any) { _ = lib.Holder{Lost: value} }`,
		"position in a literal":  `func Use(value any) { _ = &lib.Holder{"x", value} }`,
		"alias of the lost type": `func Use(value lib.Alias) { println(value.Value) }`,
		"nested literal":         `func Use(value any) { _ = []*lib.Holder{{Lost: value}} }`,
	}
	for name, use := range uses {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for path, content := range map[string]string{
				"lib/go.mod":        "module example.com/lib\n\ngo 1.24\n\nrequire example.com/gone v1.0.0\n",
				"lib/lib.go":        lib,
				"app/go.mod":        "module example.com/app\n\ngo 1.24\n\nrequire example.com/lib v1.0.0\n\nreplace example.com/lib => ../lib\n",
				"app/broken/use.go": "package broken\n\nimport \"example.com/lib\"\n\n" + use + "\n",
				// Holder has a lost field, which this package leaves alone.
				"app/main.go": "package main\n\nimport (\n\t_ \"example.com/app/broken\"\n\t\"example.com/lib\"\n)\n\nfunc main() { println(lib.Name(), lib.Holder{Name: \"x\"}.Name) }\n",
			} {
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("GOPROXY", "off")
			t.Setenv("GOFLAGS", "-mod=mod")
			report, err := Analyze(Options{
				Dir:           filepath.Join(root, "app"),
				Patterns:      []string{"./..."},
				CallGraphMode: "static",
				IncludeLocal:  true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if report.Runtime.ModulesComplete {
				t.Fatal("modulesComplete is true although a module is missing")
			}
			if report.CallGraph == nil {
				t.Fatal("no call graph")
			}
			for _, node := range report.CallGraph.Nodes {
				if node.PackagePath == "example.com/app" && node.Name == "main" {
					return
				}
			}
			t.Fatal("main, which uses nothing that was lost, is not in the call graph")
		})
	}
}
