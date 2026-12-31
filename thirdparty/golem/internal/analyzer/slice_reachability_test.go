package analyzer

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

func boolValue(v *bool) (bool, bool) {
	if v == nil {
		return false, false
	}
	return *v, true
}

// analyzeFlowRoot runs the fixture: one library main calls, one library main
// only blank-imports, both with the same parameter-to-sink flow. The blank
// import keeps the unused package's slices in the report under
// --include-all-flows; reachability has to say which flow the application can
// actually drive.
func analyzeFlowRoot(t *testing.T, options Options) *model.Report {
	t.Helper()
	options.Dir = filepath.Join("..", "..", "testdata", "flowroot")
	options.IncludeLocal = true
	options.DataFlowMode = "all"
	options.DataFlowCallGraphMode = "static"
	options.DataFlowMax = 100
	options.ToolVersion = "test"
	report, err := Analyze(options)
	if err != nil {
		t.Fatal(err)
	}
	if report.DataFlow == nil {
		t.Fatal("expected data-flow evidence")
	}
	return report
}

// expectedRooted is the verdict each flowroot stub library's slices must
// carry. Matching is on the exact package path: "unusedlib" contains
// "usedlib" as a substring, so prefix matching would merge the two buckets.
var expectedRooted = map[string]bool{
	"example.com/usedlib":   true,  // direct call
	"example.com/ifacelib":  true,  // interface dispatch only
	"example.com/fnvallib":  true,  // func value from a map only
	"example.com/drvlib":    true,  // blank import + database/sql registration
	"example.com/unusedlib": false, // blank import and nothing else
}

// assertSliceVerdicts checks every slice against expectedRooted and that every
// stub library contributed at least one slice, so a shape that silently stops
// producing slices cannot pass.
func assertSliceVerdicts(t *testing.T, report *model.Report) {
	t.Helper()
	seen := map[string]int{}
	for _, slice := range report.DataFlow.Slices {
		value, present := boolValue(slice.ReachableFromRoots)
		if !present {
			t.Fatalf("expected reachableFromRoots on every slice, got none on %#v", slice)
		}
		want, known := expectedRooted[slice.SourcePackagePath]
		if !known {
			t.Fatalf("unexpected slice source package %q in flowroot fixture", slice.SourcePackagePath)
		}
		if value != want {
			t.Fatalf("slice in %s: reachableFromRoots=%v, want %v", slice.SourcePackagePath, value, want)
		}
		seen[slice.SourcePackagePath]++
	}
	for pkg := range expectedRooted {
		if seen[pkg] == 0 {
			t.Fatalf("expected at least one slice from %s, got %v", pkg, seen)
		}
	}
	info := report.DataFlow.SliceReachability
	if info == nil || info.Status != "computed" || info.Algorithm != "rta" {
		t.Fatalf("expected computed rta sliceReachability, got %#v", info)
	}
	// Package-level view of the same graph: the driver counts as used through
	// database/sql's dispatch into Open, the blank-imported library does not,
	// and the standard library is never listed.
	packages := map[string]bool{}
	for _, p := range info.ReachablePackages {
		packages[p] = true
		if !strings.Contains(p, ".") {
			t.Fatalf("standard package %q must not be listed in reachablePackages", p)
		}
	}
	for pkg, want := range expectedRooted {
		if packages[pkg] != want {
			t.Fatalf("reachablePackages[%s]=%v, want %v (got %v)", pkg, packages[pkg], want, info.ReachablePackages)
		}
	}
	unrooted := seen["example.com/unusedlib"]
	if info.UnrootedSliceCount != unrooted || info.RootedSliceCount != len(report.DataFlow.Slices)-unrooted {
		t.Fatalf("sliceReachability counts disagree with the slices: %#v (unrooted=%d of %d)", info, unrooted, len(report.DataFlow.Slices))
	}
}

// TestAnalyzeDataFlowSliceReachabilityIndependentOfCallGraphMode pins the
// verdict to RTA whatever --callgraph is: static and VTA miss interface and
// func-value dispatch, CHA marks the blank-imported library reachable, and
// none builds no report graph at all.
func TestAnalyzeDataFlowSliceReachabilityIndependentOfCallGraphMode(t *testing.T) {
	for _, mode := range []string{"none", "static", "cha", "rta", "vta"} {
		t.Run(mode, func(t *testing.T) {
			assertSliceVerdicts(t, analyzeFlowRoot(t, Options{CallGraphMode: mode, IncludeAllFlows: true}))
		})
	}
}

func TestAnalyzeDataFlowSliceReachabilityDefaultView(t *testing.T) {
	// The default (collapse) view applies after annotation; local replacement
	// libraries are not module-cache paths, so their slices survive the view
	// and keep the verdict computed on the full graph.
	assertSliceVerdicts(t, analyzeFlowRoot(t, Options{CallGraphMode: "static"}))
}

// TestAnalyzeDataFlowSliceReachabilityLibrary covers a module with no main:
// it is judged from its exported API, which the root kinds name, while the
// call graph keeps the default roots.
func TestAnalyzeDataFlowSliceReachabilityLibrary(t *testing.T) {
	report, err := Analyze(Options{
		Dir:                   filepath.Join("..", "..", "testdata", "flowrootlib"),
		IncludeLocal:          true,
		DataFlowMode:          "all",
		DataFlowCallGraphMode: "static",
		DataFlowMax:           100,
		CallGraphMode:         "static",
		ToolVersion:           "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.DataFlow == nil || len(report.DataFlow.Slices) == 0 {
		t.Fatal("expected the library's exported API to produce a slice")
	}
	for _, slice := range report.DataFlow.Slices {
		if value, present := boolValue(slice.ReachableFromRoots); !present || !value {
			t.Fatalf("a slice in the exported API must be reached, got %#v", slice)
		}
	}
	info := report.DataFlow.SliceReachability
	if info == nil || info.Status != "computed" || info.Reason != "" || !slices.Contains(info.RootKinds, "exported") {
		t.Fatalf("expected a verdict computed from the exported API, got %#v", info)
	}
	for _, root := range report.CallGraph.Roots {
		if root.RootReason == "exported" {
			t.Fatalf("the default call graph roots must not change, got %#v", root)
		}
	}
}

// TestReachableStandardPackages covers a client that reaches crypto/tls and
// crypto/x509 only through the RoundTripper interface and a function field.
// The program uses nothing but a constant of encoding/xml.
func TestReachableStandardPackages(t *testing.T) {
	hermeticGo(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go.mod": goMod("example.com/client"),
		"main.go": `package main

import (
	"encoding/xml"
	"net/http"
)

func main() {
	http.Get("https://example.com/" + xml.Header)
}
`,
	})
	analyze := func(includeStdlib bool) *model.DataFlowSliceReachability {
		report := analyzeTree(t, Options{Dir: dir, IncludeStdlib: includeStdlib, DataFlowMode: "all", CallGraphMode: "none"})
		return report.DataFlow.SliceReachability
	}
	info := analyze(true)
	if info.Status != "computed" || !slices.Equal(info.ReachablePackages, []string{"example.com/client"}) {
		t.Fatalf("the standard library must stay out of reachablePackages, got %#v", info)
	}
	for _, pkg := range []string{"net/http", "crypto/tls", "crypto/x509"} {
		if !slices.Contains(info.ReachableStandardPackages, pkg) {
			t.Errorf("%s missing from %v", pkg, info.ReachableStandardPackages)
		}
	}
	if slices.Contains(info.ReachableStandardPackages, "encoding/xml") {
		t.Error("encoding/xml is listed although only its constant is used")
	}
	if got := analyze(false).ReachableStandardPackages; len(got) != 0 {
		t.Errorf("without --include-stdlib the list must be empty, got %v", got)
	}
}

// TestSliceReachabilityCountsSerializeZero guards the tri-state: zero rooted
// slices is an answer and must appear in the JSON, not vanish like "not
// computed" does.
func TestSliceReachabilityCountsSerializeZero(t *testing.T) {
	raw, err := json.Marshal(model.DataFlowSliceReachability{Status: "computed", Algorithm: "rta"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"rootedSliceCount":0`, `"unrootedSliceCount":0`, `"rootCount":0`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("expected %s in %s", key, raw)
		}
	}
}

func TestMergeSliceReachability(t *testing.T) {
	a := &model.DataFlowSliceReachability{Status: "computed", Algorithm: "rta", RootKinds: []string{"main"}, RootCount: 2}
	b := &model.DataFlowSliceReachability{Status: "skipped", Reason: "no-entry-roots", RootKinds: []string{"init"}, RootCount: 1}
	c := &model.DataFlowSliceReachability{Status: "computed", Algorithm: "cha", RootCount: 1}
	merged := mergeSliceReachability(nil, a)
	merged = mergeSliceReachability(merged, b)
	merged = mergeSliceReachability(merged, c)
	if len(merged.ReachablePackages) != 0 {
		t.Fatalf("no child listed packages, got %v", merged.ReachablePackages)
	}
	if merged.Status != "partial" || merged.Reason != "no-entry-roots" || merged.Algorithm != "cha,rta" || merged.RootCount != 4 {
		t.Fatalf("unexpected merge result %#v", merged)
	}
	if strings.Join(merged.RootKinds, ",") != "init,main" {
		t.Fatalf("expected unioned root kinds, got %v", merged.RootKinds)
	}
	if len(merged.ReachableStandardPackages) != 0 {
		t.Fatalf("no child listed standard packages, got %v", merged.ReachableStandardPackages)
	}
	c.ReachableStandardPackages = []string{"os", "fmt"}
	merged = mergeSliceReachability(merged, c)
	merged = mergeSliceReachability(merged, &model.DataFlowSliceReachability{ReachableStandardPackages: []string{"io", "os"}})
	if got := strings.Join(merged.ReachableStandardPackages, ","); got != "fmt,io,os" {
		t.Fatalf("expected unioned standard packages, got %s", got)
	}
	if a.Status != "computed" {
		t.Fatal("merge must not mutate the first child's metadata")
	}
}

func TestAnnotateSliceReachability(t *testing.T) {
	df := &model.DataFlowEvidence{
		Nodes: []model.DataFlowNode{
			{ID: "src-reached", FunctionID: "pkg.reached"},
			{ID: "snk-reached", FunctionID: "pkg.reached"},
			{ID: "src-unreached", FunctionID: "pkg.unreached"},
			{ID: "snk-unreached", FunctionID: "pkg.unreached"},
			{ID: "src-nofn", FunctionID: ""},
		},
		Slices: []model.DataFlowSlice{
			{ID: "s1", SourceID: "src-reached", SinkID: "snk-reached"},
			{ID: "s2", SourceID: "src-unreached", SinkID: "snk-unreached", NodeIDs: []string{"src-unreached", "snk-unreached"}},
			{ID: "s3", SourceID: "src-nofn", SinkID: "snk-unreached"},
		},
	}
	df.SliceReachability = &model.DataFlowSliceReachability{Status: "computed"}
	annotateSliceReachability(df, map[string]bool{"pkg.reached": true})
	if value, present := boolValue(df.Slices[0].ReachableFromRoots); !present || !value {
		t.Fatalf("expected s1 rooted, got present=%v value=%v", present, value)
	}
	if value, present := boolValue(df.Slices[1].ReachableFromRoots); !present || value {
		t.Fatalf("expected s2 present and not rooted, got present=%v value=%v", present, value)
	}
	if value, present := boolValue(df.Slices[2].ReachableFromRoots); !present || value {
		t.Fatalf("expected s3 present and not rooted (no function attribution on the source), got present=%v value=%v", present, value)
	}
	if df.SliceReachability.RootedSliceCount != 1 || df.SliceReachability.UnrootedSliceCount != 2 {
		t.Fatalf("expected rooted=1 unrooted=2, got %#v", df.SliceReachability)
	}
}

func TestAnnotateSliceReachabilityIntermediateHop(t *testing.T) {
	// A slice can enter reachable code in the middle: the source function is
	// unreachable but a hop on the path sits in a reachable wrapper.
	df := &model.DataFlowEvidence{
		Nodes: []model.DataFlowNode{
			{ID: "n1", FunctionID: "pkg.dead"},
			{ID: "n2", FunctionID: "pkg.live"},
		},
		Slices: []model.DataFlowSlice{
			{ID: "s1", SourceID: "n1", SinkID: "n2", NodeIDs: []string{"n1", "n2"}},
		},
	}
	annotateSliceReachability(df, map[string]bool{"pkg.live": true})
	if value, _ := boolValue(df.Slices[0].ReachableFromRoots); !value {
		t.Fatalf("expected slice rooted through its intermediate hop, got %#v", df.Slices[0])
	}
}
