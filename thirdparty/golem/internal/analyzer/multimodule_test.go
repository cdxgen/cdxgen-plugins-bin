package analyzer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// writeTree writes the files of a small project into root, keyed by
// slash-separated relative path.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// hermeticGo keeps the go command of a test away from the network and from the
// workspace and flag settings of the machine that runs it.
func hermeticGo(t *testing.T) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "")
}

func goMod(path string, extra ...string) string {
	return "module " + path + "\n\ngo 1.23\n" + strings.Join(extra, "\n") + "\n"
}

const mainSource = "package main\n\nfunc main() {}\n"

func analyzeTree(t *testing.T, options Options) *model.Report {
	t.Helper()
	options.IncludeLocal = true
	options.ToolVersion = "test"
	report, err := Analyze(options)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func packagePaths(report *model.Report) string {
	var out []string
	for _, pkg := range report.Packages {
		if len(pkg.GoFiles) > 0 {
			out = append(out, pkg.PackagePath)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func diagnosticText(report *model.Report) string {
	var out []string
	for _, d := range report.Diagnostics {
		out = append(out, d.Kind+": "+d.Message)
	}
	return strings.Join(out, "\n")
}

func TestAnalyzeWorkspaceWithoutRootModule(t *testing.T) {
	hermeticGo(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.work":       "go 1.23\n\nuse ./a\n",
		"a/go.mod":      goMod("example.com/a"),
		"a/main.go":     mainSource,
		"tools/go.mod":  goMod("example.com/tools"),
		"tools/main.go": mainSource,
	})
	report := analyzeTree(t, Options{Dir: root})
	if got := packagePaths(report); got != "example.com/a example.com/tools" {
		t.Fatalf("packages = %q\n%s", got, diagnosticText(report))
	}
	if report.Options.Directory != root || report.Runtime.WorkingDir != root || report.Options.NoRecurse {
		t.Fatalf("unexpected header %#v", report.Options)
	}
	if report.SupplyChain == nil || !report.SupplyChain.GoWorkPresent || report.SupplyChain.WorkspaceModuleCount != 1 {
		t.Fatalf("unexpected workspace evidence %#v", report.SupplyChain)
	}
	if report.Stats.RuntimeUsageCount+report.Stats.TestUsageCount != report.Stats.UsageCount {
		t.Fatalf("usage counts do not add up: %#v", report.Stats)
	}
}

func TestAnalyzeNestedModules(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"workspace":  {"go.work": "go 1.23\n\nuse (\n\t.\n\t./svc\n)\n"},
		"no-go-work": {},
	} {
		t.Run(name, func(t *testing.T) {
			hermeticGo(t)
			root := t.TempDir()
			writeTree(t, root, files)
			writeTree(t, root, map[string]string{
				"go.mod":                 goMod("example.com/m"),
				"main.go":                mainSource,
				"svc/go.mod":             goMod("example.com/m/svc"),
				"svc/main.go":            mainSource,
				"testdata/x/go.mod":      goMod("example.com/x"),
				"testdata/x/main.go":     mainSource,
				"examples/_skip/go.mod":  goMod("example.com/skip"),
				"examples/_skip/main.go": mainSource,
			})
			report := analyzeTree(t, Options{Dir: root})
			if got := packagePaths(report); got != "example.com/m example.com/m/svc" {
				t.Fatalf("packages = %q\n%s", got, diagnosticText(report))
			}
			for _, delta := range report.BuildShapeDeltas {
				t.Errorf("unexpected build shape delta %#v", delta)
			}
			for _, options := range []Options{{Dir: root, NoRecurse: true}, {Dir: root, Patterns: []string{"."}}} {
				if got := packagePaths(analyzeTree(t, options)); got != "example.com/m" {
					t.Fatalf("single load packages = %q", got)
				}
			}
		})
	}
}

func TestAnalyzeSingleModuleReportUnchanged(t *testing.T) {
	hermeticGo(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{"go.mod": goMod("example.com/m"), "main.go": mainSource})
	recursive := analyzeTree(t, Options{Dir: root, CallGraphMode: "static"})
	single := analyzeTree(t, Options{Dir: root, CallGraphMode: "static", NoRecurse: true})
	single.Options.NoRecurse = false
	left, err := json.Marshal(recursive)
	if err != nil {
		t.Fatal(err)
	}
	right, err := json.Marshal(single)
	if err != nil {
		t.Fatal(err)
	}
	if string(left) != string(right) {
		t.Fatalf("reports differ:\n%s\n%s", left, right)
	}
}

func TestAnalyzeModulesWithDifferentDependencyVersions(t *testing.T) {
	hermeticGo(t)
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	dep := "package dep\n\nfunc Run() { helper() }\n\nfunc helper() {}\n"
	uses := "package main\n\nimport \"example.com/dep\"\n\nfunc main() { dep.Run() }\n"
	writeTree(t, base, map[string]string{
		"v1/go.mod":        goMod("example.com/dep"),
		"v1/dep.go":        dep,
		"v2/go.mod":        goMod("example.com/dep"),
		"v2/dep.go":        dep,
		"repo/go.mod":      goMod("example.com/m", "require example.com/dep v1.0.5", "replace example.com/dep => ../v1"),
		"repo/main.go":     uses,
		"repo/svc/go.mod":  goMod("example.com/m/svc", "require example.com/dep v1.1.0", "replace example.com/dep => ../../v2"),
		"repo/svc/main.go": uses,
	})
	report := analyzeTree(t, Options{Dir: root, CallGraphMode: "static", DependencyDetail: "full"})
	var versions []string
	for _, mod := range report.Modules {
		if mod.Path == "example.com/dep" {
			versions = append(versions, mod.Version)
		}
	}
	if strings.Join(versions, " ") != "v1.0.5 v1.1.0" {
		t.Fatalf("versions = %v\n%s", versions, diagnosticText(report))
	}
	want := func(filename string) string {
		if strings.Contains(filename, string(filepath.Separator)+"svc"+string(filepath.Separator)) {
			return "v1.1.0"
		}
		return "v1.0.5"
	}
	for _, usage := range report.Usages {
		if usage.PackagePath == "example.com/dep" && usage.Module.Version != want(usage.Range.Start.Filename) {
			t.Errorf("usage %s has version %s", usage.ID, usage.Module.Version)
		}
	}
	for _, imported := range report.Imports {
		if imported.Path == "example.com/dep" && imported.Module.Version != want(imported.Range.Start.Filename) {
			t.Errorf("import in %s has version %s", imported.Range.Start.Filename, imported.Module.Version)
		}
	}
	nodes := map[string]model.CallGraphNode{}
	for _, node := range report.CallGraph.Nodes {
		if _, ok := nodes[node.ID]; ok {
			t.Errorf("duplicate node %s", node.ID)
		}
		nodes[node.ID] = node
	}
	depEdges := 0
	for _, edge := range report.CallGraph.Edges {
		source, target := nodes[edge.SourceID], nodes[edge.TargetID]
		if source.PURL != edge.SourcePURL || target.PURL != edge.SinkPURL {
			t.Errorf("edge %s joins nodes of another version: %s %s, nodes %s %s", edge.ID, edge.SourcePURL, edge.SinkPURL, source.PURL, target.PURL)
		}
		if target.PackagePath == "example.com/dep" {
			depEdges++
		}
	}
	// main to Run and Run to helper, once for each version.
	if depEdges < 4 {
		t.Errorf("dependency edges = %d, want at least 4", depEdges)
	}
	reachable := map[string]bool{}
	for _, node := range report.CallGraph.Reachability.Nodes {
		reachable[node.NodeID] = node.ReachableFromRoots
	}
	for id, node := range nodes {
		if node.PackagePath == "example.com/dep" && node.Name != "init" && !reachable[id] {
			t.Errorf("node %s is not reachable", id)
		}
	}
}

func TestAnalyzeLoadFailures(t *testing.T) {
	missing := "package main\n\nimport _ \"example.invalid/missing\"\n\nfunc main() {}\n"
	inconsistentVendor := map[string]string{
		"go.mod":             goMod("example.com/v", "require example.com/dep v1.0.0", "replace example.com/dep => ./none"),
		"main.go":            mainSource,
		"vendor/modules.txt": "",
	}
	for name, tc := range map[string]struct {
		files  map[string]string
		failed bool
	}{
		"inconsistent vendor directory": {inconsistentVendor, true},
		"module without go files":       {map[string]string{"go.mod": goMod("example.com/m")}, false},
		"excluded by build constraint":  {map[string]string{"go.mod": goMod("example.com/m"), "main.go": "//go:build never\n\n" + mainSource}, false},
		"missing dependency":            {map[string]string{"go.mod": goMod("example.com/m"), "main.go": missing}, false},
		"one module of two fails": {map[string]string{
			"go.mod": goMod("example.com/m"), "main.go": mainSource,
			"bad/go.mod": "not a go.mod\n", "bad/main.go": mainSource,
		}, false},
		"every module fails": {map[string]string{
			"a/go.mod": "not a go.mod\n", "a/main.go": mainSource,
			"b/go.mod": "not a go.mod\n", "b/main.go": mainSource,
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			hermeticGo(t)
			root := t.TempDir()
			writeTree(t, root, tc.files)
			report := analyzeTree(t, Options{Dir: root})
			if got := report.LoadFailure != ""; got != tc.failed {
				t.Fatalf("load failure = %q\n%s", report.LoadFailure, diagnosticText(report))
			}
			if tc.failed && len(report.Diagnostics) == 0 {
				t.Fatal("a failed load has no diagnostic")
			}
			if name == "one module of two fails" && !strings.Contains(diagnosticText(report), "recurse: "+filepath.Join(root, "bad")) {
				t.Fatalf("no diagnostic for the failed module:\n%s", diagnosticText(report))
			}
		})
	}
}

func TestAnalyzeBrokenWorkspaces(t *testing.T) {
	for name, tc := range map[string]struct {
		goWork, svcPath, diagnostic string
	}{
		"unparsable":         {"use (\n", "example.com/m/svc", "cannot be loaded"},
		"missing directory":  {"go 1.23\n\nuse (\n\t.\n\t./gone\n)\n", "example.com/m/svc", "has no go.mod"},
		"duplicate path":     {"go 1.23\n\nuse (\n\t.\n\t./svc\n)\n", "example.com/m", "appears in both"},
		"module outside dir": {"go 1.23\n\nuse (\n\t.\n\t../outside\n)\n", "example.com/m/svc", "outside the analysed directory"},
	} {
		t.Run(name, func(t *testing.T) {
			hermeticGo(t)
			base := t.TempDir()
			root := filepath.Join(base, "repo")
			writeTree(t, base, map[string]string{
				"outside/go.mod":   goMod("example.com/outside"),
				"outside/main.go":  mainSource,
				"repo/go.work":     tc.goWork,
				"repo/go.mod":      goMod("example.com/m"),
				"repo/main.go":     mainSource,
				"repo/svc/go.mod":  goMod(tc.svcPath),
				"repo/svc/main.go": mainSource,
			})
			report := analyzeTree(t, Options{Dir: root})
			if len(report.Files) != 2 || report.LoadFailure != "" {
				t.Fatalf("files = %d\n%s", len(report.Files), diagnosticText(report))
			}
			for _, file := range report.Files {
				if !isWithin(root, file.Path) {
					t.Errorf("file outside the analysed directory: %s", file.Path)
				}
			}
			if !strings.Contains(diagnosticText(report), tc.diagnostic) {
				t.Errorf("diagnostics:\n%s", diagnosticText(report))
			}
			if _, err := os.Stat(filepath.Join(root, "go.work.sum")); err == nil {
				t.Error("go.work.sum was written into the analysed tree")
			}
		})
	}
}

func TestAnalyzeKeepsAnalystGOWORK(t *testing.T) {
	hermeticGo(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.work":      "go 1.23\n\nuse ./a\n",
		"a/go.mod":     goMod("example.com/a", "require example.com/lib v1.0.0"),
		"a/main.go":    "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.Run() }\n",
		"go.work.a":    "go 1.23\n\nuse (\n\t./a\n\t./lib\n)\n",
		"lib/go.mod":   goMod("example.com/lib"),
		"lib/lib.go":   "package lib\n\nfunc Run() {}\n",
		"other/go.mod": goMod("example.com/other"),
		"other/o.go":   "package other\n",
	})
	t.Setenv("GOWORK", filepath.Join(root, "go.work.a"))
	report := analyzeTree(t, Options{Dir: root})
	// lib resolves through the chosen workspace; other is not part of it and
	// is not loaded with GOWORK=off behind the analyst's back.
	if got := packagePaths(report); got != "example.com/a example.com/lib" {
		t.Fatalf("packages = %q\n%s", got, diagnosticText(report))
	}
}

func TestAnalyzeUnreadableDirectoryAndSymlinkLoop(t *testing.T) {
	hermeticGo(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod": goMod("example.com/m"), "main.go": mainSource,
		"svc/go.mod": goMod("example.com/m/svc"), "svc/main.go": mainSource,
		"data/keep": "",
	})
	if err := os.Symlink(root, filepath.Join(root, "svc", "loop")); err != nil {
		t.Skip(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(root, "data")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	for _, dir := range []string{root, link} {
		report := analyzeTree(t, Options{Dir: dir})
		if got := packagePaths(report); got != "example.com/m example.com/m/svc" {
			t.Fatalf("packages = %q\n%s", got, diagnosticText(report))
		}
		if _, err := os.ReadDir(locked); err != nil && !strings.Contains(diagnosticText(report), "unreadable") {
			t.Errorf("no diagnostic for the unreadable directory:\n%s", diagnosticText(report))
		}
	}
}

func TestAnalyzeOnlyIgnoredModules(t *testing.T) {
	hermeticGo(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{"testdata/x/go.mod": goMod("example.com/x"), "testdata/x/main.go": mainSource})
	if _, err := Analyze(Options{Dir: root}); err == nil || !strings.Contains(err.Error(), "no analyzable child modules") {
		t.Fatalf("err = %v", err)
	}
	// The directory given may itself be one the go command ignores.
	if got := packagePaths(analyzeTree(t, Options{Dir: filepath.Join(root, "testdata")})); got != "example.com/x" {
		t.Fatalf("packages = %q", got)
	}
}

// A module without a verdict says nothing about the packages it uses, so the
// merged report is partial even where another module judged every slice, and
// the slices keep the verdicts there are, whichever module comes first.
func TestMergeReportsKeepsSliceVerdicts(t *testing.T) {
	rooted := true
	judged := func() *model.Report {
		return &model.Report{DataFlow: &model.DataFlowEvidence{
			Slices:            []model.DataFlowSlice{{ID: "s", ReachableFromRoots: &rooted}},
			SliceReachability: &model.DataFlowSliceReachability{Status: "computed"},
		}}
	}
	withheld := func() *model.Report {
		return &model.Report{DataFlow: &model.DataFlowEvidence{
			Slices:            []model.DataFlowSlice{{ID: "s"}},
			SliceReachability: &model.DataFlowSliceReachability{Status: "skipped", Reason: "no-entry-roots"},
		}}
	}
	for _, c := range []struct {
		dst, src       *model.Report
		status, reason string
	}{
		{judged(), withheld(), "partial", "no-entry-roots"},
		{withheld(), judged(), "partial", "no-entry-roots"},
		{judged(), judged(), "computed", ""},
	} {
		mergeReports(c.dst, c.src)
		df := c.dst.DataFlow
		if got := df.SliceReachability; got.Status != c.status || got.Reason != c.reason {
			t.Errorf("reachability = %#v, want %s %q", got, c.status, c.reason)
		}
		if len(df.Slices) != 1 || df.Slices[0].ReachableFromRoots == nil || !*df.Slices[0].ReachableFromRoots {
			t.Errorf("slices = %#v", df.Slices)
		}
	}
}
