package analyzer

import (
	"go/token"
	"go/types"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// libraryDeps is what the libraries under test depend on. depa.Used is
// harmless, and everything else in depa leads to depb, whose only function
// holds a flow from the environment to a command.
var libraryDeps = map[string]string{
	"depa/go.mod": goMod("example.com/depa", "require example.com/depb v0.0.0"),
	"depa/a.go": `package depa

import "example.com/depb"

type Doer interface{ Do() }

type worker struct{}

func (worker) Do() { depb.Danger() }

type Client struct{}

func (*Client) Do() { depb.Danger() }

func Used() string    { return "ok" }
func Unused()         { depb.Danger() }
func NewDoer() Doer   { return worker{} }
func Generic[T any]() { depb.Danger() }
`,
	"depb/go.mod": goMod("example.com/depb"),
	"depb/b.go": `package depb

import (
	"os"
	"os/exec"
)

func Danger() { _ = exec.Command("sh", "-c", os.Getenv("X")).Run() }
`,
}

// libraryMod is the go.mod of a module one directory below the dependencies.
func libraryMod(path string) string {
	return goMod(path,
		"require example.com/depa v0.0.0", "require example.com/depb v0.0.0",
		"replace example.com/depa => ../depa", "replace example.com/depb => ../depb")
}

// analyzeLibrary analyses files, which lie in the directory lib, with the
// dependencies next to it.
func analyzeLibrary(t *testing.T, files map[string]string, options Options) *model.Report {
	t.Helper()
	hermeticGo(t)
	root := t.TempDir()
	writeTree(t, root, libraryDeps)
	tree := map[string]string{"lib/go.mod": libraryMod("example.com/lib")}
	for name, content := range files {
		tree["lib/"+name] = content
	}
	writeTree(t, root, tree)
	options.Dir = filepath.Join(root, "lib")
	options.DataFlowMode = "all"
	options.IncludeAllFlows = true
	report := analyzeTree(t, options)
	if report.DataFlow == nil || report.DataFlow.SliceReachability == nil {
		t.Fatalf("no slice reachability\n%s", diagnosticText(report))
	}
	return report
}

// checkDanger checks the verdict of the flow in depb, in its slice and in the
// package list.
func checkDanger(t *testing.T, report *model.Report, want bool) {
	t.Helper()
	info := report.DataFlow.SliceReachability
	if info.Status != "computed" || info.Reason != "" {
		t.Fatalf("reachability = %#v\n%s", info, diagnosticText(report))
	}
	if got := slices.Contains(info.ReachablePackages, "example.com/depb"); got != want {
		t.Errorf("depb reachable = %v, want %v in %v", got, want, info.ReachablePackages)
	}
	found := 0
	for _, slice := range report.DataFlow.Slices {
		if slice.SourcePackagePath != "example.com/depb" {
			continue
		}
		found++
		if value, present := boolValue(slice.ReachableFromRoots); !present || value != want {
			t.Errorf("slice verdict = %v (present %v), want %v", value, present, want)
		}
	}
	if found == 0 {
		t.Error("no slice in depb")
	}
}

func TestLibraryReachability(t *testing.T) {
	const imports = "package lib\n\nimport \"example.com/depa\"\n\n"
	// blank keeps depb in the build of a library that does not call it.
	const blank = "package lib\n\nimport _ \"example.com/depa\"\n"
	for _, c := range []struct {
		name   string
		files  map[string]string
		danger bool
	}{
		{"unused dependency function", map[string]string{"lib.go": imports + `func Hello() string { return depa.Used() }`}, false},
		{"unexported caller", map[string]string{"lib.go": imports + `func Hello() string { return depa.Used() }
func hidden() { depa.Unused() }`}, false},
		{"through another package", map[string]string{"lib.go": imports + `func Hello() { depa.Unused() }`}, true},
		{"exported method", map[string]string{"lib.go": imports + `type T struct{}
func (*T) Hello() { depa.Unused() }`}, true},
		{"method of an unexported type nobody hands out", map[string]string{"lib.go": imports + `func Hello() string { return depa.Used() }
type t struct{}
func (t) Do() { depa.Unused() }`}, false},
		{"exported generic function", map[string]string{"lib.go": imports + `func Hello[T any](T) { depa.Unused() }`}, true},
		{"generic function calling a generic function", map[string]string{"lib.go": imports + `func Hello[T any](T) { depa.Generic[[]T]() }`}, true},
		{"harmless generic function", map[string]string{"lib.go": imports + `func Hello[T any](v T) any { _ = depa.Used(); return []T{v} }`}, false},
		{"method of a generic type", map[string]string{"lib.go": imports + `type T[K comparable] struct{ m map[K]int }
func (t *T[K]) Hello() { depa.Unused() }`}, true},
		{"generic implementation behind a generic interface", map[string]string{"lib.go": imports + `type Store[K any] interface{ Get(K) }
type mem[K any] struct{}
func (mem[K]) Get(K) { depa.Unused() }
func New[K any]() Store[K] { return mem[K]{} }`}, true},
		{"generic method returning its own type", map[string]string{
			"go.mod": strings.Replace(libraryMod("example.com/lib"), "go 1.23", "go 1.27", 1),
			"lib.go": imports + `type Box[T any] struct{ v T }
func (b Box[T]) Map[U any](f func(T) U) Box[U] { depa.Unused(); return Box[U]{f(b.v)} }`,
		}, true},
		{"unexported type behind a returned interface", map[string]string{"lib.go": imports + `type Doer interface{ Do() }
type t struct{}
func (t) Do() { depa.Unused() }
func New() Doer { return t{} }`}, true},
		{"unexported type returned as it is", map[string]string{"lib.go": imports + `type t struct{}
func (t) Do() { depa.Unused() }
func New() t { return t{} }`}, true},
		{"unexported type behind an exported variable", map[string]string{"lib.go": imports + `type t struct{}
func (t) Do() { depa.Unused() }
var Default interface{ Do() } = t{}`}, true},
		{"interface value made by the dependency", map[string]string{"lib.go": imports + `func New() interface{ Do() } { return depa.NewDoer() }`}, true},
		{"value given to a callback", map[string]string{"lib.go": imports + `func Walk(f func(depa.Doer)) { f(depa.NewDoer()) }`}, true},
		{"returned closure", map[string]string{"lib.go": imports + `func Hello() func() { return func() { depa.Unused() } }`}, true},
		{"function variable", map[string]string{"lib.go": imports + `var Hello = depa.Unused`}, true},
		{"embedded dependency type", map[string]string{"lib.go": imports + `type T struct{ *depa.Client }`}, true},
		{"alias of a dependency type", map[string]string{"lib.go": imports + `type T = depa.Client`}, true},
		{"function named main in a library package", map[string]string{"lib.go": imports + `func main() {}
func Hello() { depa.Unused(); main() }`}, true},
		{"plugin", map[string]string{"lib.go": strings.Replace(imports, "package lib", "package main", 1) + `func Hello() { depa.Unused() }`}, true},
		{"internal package nobody uses", map[string]string{
			"lib.go":        imports + `func Hello() string { return depa.Used() }`,
			"internal/x.go": strings.Replace(imports, "package lib", "package internal", 1) + `func Hidden() { depa.Unused() }`,
		}, false},
		{"internal package the API uses", map[string]string{
			"lib.go":        "package lib\n\nimport \"example.com/lib/internal\"\n\nfunc Hello() { internal.Hidden() }",
			"internal/x.go": strings.Replace(imports, "package lib", "package internal", 1) + `func Hidden() { depa.Unused() }`,
		}, true},
		{"no functions", map[string]string{"lib.go": blank}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkDanger(t, analyzeLibrary(t, c.files, Options{}), c.danger)
		})
	}
}

// A dependency type that crosses the API is callable by the program that uses
// the library. The control passes the type in the other direction only.
func TestLibraryReachabilityDependencyTypes(t *testing.T) {
	const imports = "package lib\n\nimport \"example.com/depa\"\n\n"
	checkDanger(t, analyzeLibrary(t, map[string]string{"lib.go": imports + `func New() *depa.Client { return &depa.Client{} }`}, Options{}), true)
	checkDanger(t, analyzeLibrary(t, map[string]string{"lib.go": imports + `func Use(*depa.Client) {}`}, Options{}), false)
}

func TestLibraryReachabilityWithheld(t *testing.T) {
	const imports = "package lib\n\nimport \"example.com/depa\"\n\n"
	for _, c := range []struct {
		name    string
		files   map[string]string
		options Options
	}{
		{"only unexported code, used by a test", map[string]string{
			"lib.go":      imports + `func hello() { depa.Unused() }`,
			"lib_test.go": "package lib\n\nimport \"testing\"\n\nfunc TestHello(t *testing.T) { hello() }",
		}, Options{}},
		{"only internal packages", map[string]string{
			"internal/x.go": strings.Replace(imports, "package lib", "package internal", 1) + `func Hello() { depa.Unused() }`,
		}, Options{}},
		{"exports in a file that is not loaded", map[string]string{
			"lib.go":  imports + `func Hello() string { return depa.Used() }`,
			"main.go": "package lib\n\nimport \"C\"\n\nimport \"example.com/depa\"\n\n//export Run\nfunc Run() { depa.Unused() }",
		}, Options{CgoEnabled: "0"}},
		{"package with an error", map[string]string{
			"lib.go":   imports + `func Hello() string { return depa.Used() }`,
			"x/bad.go": "package x\n\nfunc Bad() { undefined() }",
		}, Options{}},
		{"explicit roots", map[string]string{
			"lib.go": imports + `func Hello() string { return depa.Used() }`,
		}, Options{Roots: []string{"init"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			report := analyzeLibrary(t, c.files, c.options)
			info := report.DataFlow.SliceReachability
			if info.Status != "skipped" || info.Reason != "no-entry-roots" || len(info.ReachablePackages) != 0 {
				t.Errorf("reachability = %#v", info)
			}
			for _, slice := range report.DataFlow.Slices {
				if slice.ReachableFromRoots != nil {
					t.Errorf("unexpected verdict on %#v", slice)
				}
			}
		})
	}
}

// With cgo on, a function is callable from C by its //export directive.
func TestLibraryReachabilityCgoExport(t *testing.T) {
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler")
	}
	report := analyzeLibrary(t, map[string]string{
		"lib.go": "package lib\n\nimport \"C\"\n\nimport \"example.com/depa\"\n\n//export run\nfunc run() { depa.Unused() }",
	}, Options{CgoEnabled: "1"})
	checkDanger(t, report, true)
}

// One tree holds an application, a library that uses depa on its own, and
// modules without any function to judge. Each has a verdict, so the merged
// report has one, and it covers what every module uses.
func TestLibraryReachabilityWorkspace(t *testing.T) {
	const app = "package main\n\nimport \"example.com/depa\"\n\nfunc main() { println(depa.Used()) }\n"
	for _, c := range []struct {
		name, library, status string
		danger                bool
	}{
		{"unused", `func Hello() string { return depa.Used() }`, "computed", false},
		{"used by the library only", `func Hello() { depa.Unused() }`, "computed", true},
		{"withheld for the library", `func hello() { depa.Unused() }`, "partial", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			hermeticGo(t)
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"app/go.mod":         libraryMod("example.com/app"),
				"app/main.go":        app,
				"lib/go.mod":         libraryMod("example.com/lib"),
				"lib/lib.go":         "package lib\n\nimport \"example.com/depa\"\n\n" + c.library + "\n",
				"types/go.mod":       goMod("example.com/types"),
				"types/types.go":     "package types\n\ntype ID string\n",
				"itests/go.mod":      goMod("example.com/itests"),
				"itests/any_test.go": "package itests\n\nimport \"testing\"\n\nfunc TestAny(t *testing.T) {}\n",
			})
			deps := t.TempDir()
			writeTree(t, deps, libraryDeps)
			// The dependencies stay outside the analysed tree.
			for _, dir := range []string{"app", "lib"} {
				mod := strings.ReplaceAll(libraryMod("example.com/"+dir), "../dep", filepath.ToSlash(deps)+"/dep")
				writeTree(t, root, map[string]string{dir + "/go.mod": mod})
			}
			report := analyzeTree(t, Options{Dir: root, DataFlowMode: "all", IncludeAllFlows: true})
			if c.status == "computed" {
				checkDanger(t, report, c.danger)
			}
			info := report.DataFlow.SliceReachability
			if info.Status != c.status {
				t.Errorf("reachability = %#v\n%s", info, diagnosticText(report))
			}
			if !slices.Contains(info.ReachablePackages, "example.com/depa") {
				t.Errorf("depa missing from %v", info.ReachablePackages)
			}
		})
	}
}

// An application judges the packages it loads from a library of the same tree,
// so what it leaves unused stays unreached. The rest of the library, and a
// library whose only application is an example below it, keep their own API.
func TestLibraryReachabilityOfAnApplicationsLibrary(t *testing.T) {
	const imports = "package lib\n\nimport \"example.com/depa\"\n\n"
	const app = "package main\n\nimport \"example.com/lib\"\n\nfunc main() { println(lib.Hello()) }\n"
	lib := imports + "func Hello() string { return depa.Used() }\n\nfunc Unused() { depa.Unused() }\n"
	for _, c := range []struct {
		name, app, lib string
		extra          map[string]string
		danger         bool
	}{
		{"library below the application", ".", "z/lib", nil, false},
		{"library before its application", "z", "lib", nil, false},
		{"another package of the library", "z", "lib", map[string]string{"lib/other/o.go": "package other\n\nimport \"example.com/lib\"\n\nfunc Hello() { lib.Unused() }\n"}, true},
		{"application below the library", "lib/examples", "lib", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			hermeticGo(t)
			deps := filepath.ToSlash(t.TempDir())
			writeTree(t, deps, libraryDeps)
			root := t.TempDir()
			replaced := func(path string, extra ...string) string {
				mod := strings.ReplaceAll(libraryMod(path), "../dep", deps+"/dep")
				return mod + strings.Join(extra, "\n") + "\n"
			}
			writeTree(t, root, map[string]string{
				c.app + "/go.mod":  replaced("example.com/app", "require example.com/lib v0.0.0", "replace example.com/lib => "+filepath.ToSlash(filepath.Join(root, c.lib))),
				c.app + "/main.go": app,
				c.lib + "/go.mod":  replaced("example.com/lib"),
				c.lib + "/lib.go":  lib,
			})
			writeTree(t, root, c.extra)
			checkDanger(t, analyzeTree(t, Options{Dir: root, DataFlowMode: "all", IncludeAllFlows: true}), c.danger)
		})
	}
}

// Type arguments that grow without end are a compile error, but the walk over
// the types must end on source that has it.
func TestBoundedTypeEnds(t *testing.T) {
	pkg := types.NewPackage("example.com/p", "p")
	param := types.NewTypeParam(types.NewTypeName(token.NoPos, pkg, "T", nil), types.Universe.Lookup("any").Type())
	list := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "List", nil), types.NewStruct(nil, nil), nil)
	list.SetTypeParams([]*types.TypeParam{param})
	var T types.Type = types.Typ[types.Int]
	for range maxTypeNesting {
		var err error
		if T, err = types.Instantiate(nil, list, []types.Type{T}, true); err != nil {
			t.Fatal(err)
		}
		if boundedType(T) != T {
			t.Errorf("%s must be followed as it is", T)
		}
	}
	T, err := types.Instantiate(nil, list, []types.Type{T}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := boundedType(T); got != types.Type(list) {
		t.Errorf("boundedType(%s) = %s, want the generic type", T, got)
	}
}
