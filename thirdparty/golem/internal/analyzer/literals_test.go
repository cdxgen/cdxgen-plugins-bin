package analyzer

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// reachedFrom walks the static calls of the graph and of its literals.
func reachedFrom(graph *model.CallGraph, sources ...string) map[string]bool {
	seen := map[string]bool{}
	queue := append([]string(nil), sources...)
	edges := append(append([]model.CallGraphEdge(nil), graph.Edges...), graph.LiteralEdges...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		for _, edge := range edges {
			if edge.SourceID == id && edge.Static {
				queue = append(queue, edge.TargetID)
			}
		}
	}
	return seen
}

// TestHandlerFunctions holds that each route of the fixture reaches the
// function named after it, and no other route's.
func TestHandlerFunctions(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "handlers"), IncludeLocal: true, CallGraphMode: "static", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"/literal":  {"literalCalls"},
		"/nested":   {"nestedCalls"},
		"/factory":  {"factoryCalls"},
		"/wrapped":  {"wrappedCalls", "wrappingCalls"},
		"/method":   {"methodCalls"},
		"/serve":    {"serveCalls"},
		"/value":    {"valueCalls"},
		"/variable": {"variableCalls"},
		"/named":    {"namedCalls"},
		"/timeout":  {"timeoutCalls"},
	}
	routes := 0
	for _, endpoint := range report.APIEndpoints {
		if endpoint.Kind != "http-route" {
			continue
		}
		routes++
		path := "/" + strings.TrimPrefix(endpoint.Path, "/")
		var got []string
		for id := range reachedFrom(report.CallGraph, endpoint.HandlerFunctions...) {
			if name, ok := strings.CutPrefix(id, "handlers."); ok && strings.HasSuffix(name, "Calls") && !strings.Contains(name, "$") {
				got = append(got, name)
			}
		}
		if strings.Join(uniqueSorted(got), ",") != strings.Join(want[path], ",") {
			t.Errorf("%s (%v): reaches %v, want %v", path, endpoint.HandlerFunctions, got, want[path])
		}
	}
	if routes != len(want) {
		t.Errorf("got %d routes, want %d", routes, len(want))
	}
	// Literals run at once, started or deferred have a path from main.
	fromMain := reachedFrom(report.CallGraph, "handlers.main")
	for _, name := range []string{"immediateCalls", "goCalls", "deferCalls"} {
		if !fromMain["handlers."+name] {
			t.Errorf("main does not reach %s", name)
		}
	}
	if fromMain["handlers.unreachedCalls"] || fromMain["handlers.literalCalls"] {
		t.Error("main reaches a function it never calls")
	}
	// The graph itself holds what it held.
	for _, edge := range report.CallGraph.LiteralEdges {
		for _, held := range report.CallGraph.Edges {
			if held.SourceID == edge.SourceID && held.TargetID == edge.TargetID {
				t.Errorf("%s -> %s is reported twice", edge.SourceID, edge.TargetID)
			}
		}
	}
}

// TestRouterHandlerFunctions is the same for the routers golem knows.
func TestRouterHandlerFunctions(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "handlers-routers"), IncludeLocal: true, CallGraphMode: "static", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"/gin": "ginAuthCalls,ginCalls", "/v1/gin-group": "ginGroupCalls",
		"/chi": "chiCalls", "/chi-group": "chiGroupCalls",
		"/echo": "echoAuthCalls,echoCalls", "/fiber": "fiberCalls",
		"/gorilla": "gorillaCalls", "/gorilla-web": "gorillaWebCalls",
	}
	found := map[string]bool{}
	for _, endpoint := range report.APIEndpoints {
		path := "/" + strings.TrimPrefix(endpoint.Path, "/")
		expected, ok := want[path]
		if !ok || endpoint.Kind != "http-route" {
			continue
		}
		found[path] = true
		var got []string
		for id := range reachedFrom(report.CallGraph, endpoint.HandlerFunctions...) {
			if name, ok := strings.CutPrefix(id, "handlersrouters."); ok && strings.HasSuffix(name, "Calls") && !strings.Contains(name, "$") {
				got = append(got, name)
			}
		}
		if strings.Join(uniqueSorted(got), ",") != expected {
			t.Errorf("%s (%v): reaches %v, want %s", path, endpoint.HandlerFunctions, got, expected)
		}
	}
	if len(found) != len(want) {
		t.Errorf("routes found: %v", found)
	}
}
