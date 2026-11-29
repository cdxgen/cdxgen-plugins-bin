package exporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

func TestGraphExportsEscapeXML(t *testing.T) {
	graph := &model.CallGraph{Nodes: []model.CallGraphNode{{ID: "a&b", Name: "A<B", Label: "A<B", Kind: "function"}}, Edges: []model.CallGraphEdge{{ID: "e&1", SourceID: "a&b", TargetID: "a&b", CallType: "static", Static: true}}}
	var graphml bytes.Buffer
	if err := GraphML(&graphml, graph); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(graphml.String(), "A<B") || !strings.Contains(graphml.String(), "A&lt;B") {
		t.Fatalf("graphml did not escape label: %s", graphml.String())
	}
	var gexf bytes.Buffer
	if err := GEXF(&gexf, graph); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gexf.String(), "a&b") || !strings.Contains(gexf.String(), "a&amp;b") {
		t.Fatalf("gexf did not escape id: %s", gexf.String())
	}
}

// TestWriteJSONMatchesWholeDocumentEncoding pins the streaming renderer to
// the bytes a whole-document marshalling produces: the envelope is written by
// hand, so this is the check that the two agree, per field and per indent.
func TestWriteJSONMatchesWholeDocumentEncoding(t *testing.T) {
	report := &model.Report{
		SchemaVersion:   "test",
		Tool:            model.ToolInfo{Name: "golem", Version: "test"},
		Runtime:         model.RuntimeInfo{GoVersion: "go1.27"},
		Options:         model.AnalysisOptions{Patterns: []string{"./..."}, Directory: "/tmp/demo"},
		RootModules:     []model.Module{{Path: "example.com/app", PURL: "pkg:golang/example.com/app"}},
		Modules:         []model.Module{{Path: "golang.org/x/mod", PURL: "pkg:golang/golang.org/x/mod"}},
		Packages:        []model.PackageEvidence{{ID: "p1", Name: "app", PackagePath: "example.com/app"}},
		Files:           []model.FileEvidence{{Path: "main.go", PackagePath: "example.com/app"}},
		Imports:         []model.ImportUsage{{Path: "net/http", AliasKind: "package"}},
		Declarations:    []model.Declaration{{ID: "d1", Name: "main", Kind: "function", PackagePath: "example.com/app"}},
		Usages:          []model.LibraryUsage{{ID: "u1", Kind: "call", Name: "Get"}},
		BuildDirectives: []model.BuildDirective{{Kind: "build-constraint", Text: "//go:build linux"}},
		NativeBoundary:  []model.NativeCall{{ID: "nc1", GoSymbol: "main.f", CSymbol: "printf", Direction: "call-out"}},
		APIEndpoints:    []model.APIEndpoint{{Method: "GET", Path: "/x"}},
		ExternalURLs:    []model.ExternalURL{{ID: "x1", URL: "https://example.com"}},
		Services:        []model.ServiceEvidence{{ID: "sv1", Name: "svc", Kind: "api"}},
		SecuritySignals: []model.SecuritySignal{{ID: "s1", Category: "sql"}},
		Crypto:          &model.CryptoEvidence{Libraries: []model.CryptoLibrary{{ID: "lib1", Path: "crypto"}}, Properties: map[string]string{"k": "v"}},
		DataFlow: &model.DataFlowEvidence{
			Mode:   "security",
			Nodes:  []model.DataFlowNode{{ID: "n1", Kind: "source", Name: "r"}},
			Edges:  []model.DataFlowEdge{{ID: "e1", Kind: "flow"}},
			Slices: []model.DataFlowSlice{{ID: "s1", RuleID: "GOLEM-DATAFLOW-TEST", FlowKey: "k1"}},
			Stats:  model.DataFlowStats{},
		},
		SupplyChain: &model.SupplyChainEvidence{GoDirectiveVersion: "1.27"},
		Cgo:         &model.CgoEvidence{Mode: "enabled", PackageCount: 2},
		CallGraph: &model.CallGraph{
			Mode:      "rta",
			Algorithm: "rta",
			Roots:     []model.CallGraphRoot{{ID: "r1", Function: "main"}},
			Reachability: &model.ReachabilityInfo{
				Nodes: []model.ReachableNode{{NodeID: "n1", ReachableFromRoots: true, RootIDs: []string{"r1"}}},
				Paths: []model.WitnessPath{{Symbol: "main", NodeIDs: []string{"n1"}, Depth: 1}},
			},
			Nodes:       []model.CallGraphNode{{ID: "n1", Name: "main", Kind: "function"}},
			Edges:       []model.CallGraphEdge{{ID: "e1", SourceID: "n1", TargetID: "n1", CallType: "static"}},
			Diagnostics: []model.Diagnostic{{Kind: "note", Message: "ok"}},
			Stats:       model.GraphStats{NodeCount: 1, EdgeCount: 1},
		},
		Diagnostics: []model.Diagnostic{{Kind: "note", Message: "ok"}},
		Stats:       model.Stats{FileCount: 1},
	}
	for _, pretty := range []bool{false, true} {
		var streamed bytes.Buffer
		if err := Write(&streamed, report, FormatJSON, pretty); err != nil {
			t.Fatal(err)
		}
		var whole bytes.Buffer
		enc := json.NewEncoder(&whole)
		enc.SetEscapeHTML(false)
		if pretty {
			enc.SetIndent("", "  ")
		}
		if err := enc.Encode(report); err != nil {
			t.Fatal(err)
		}
		if streamed.String() != whole.String() {
			if pretty {
				t.Fatalf("pretty streamed output differs from whole-document encoding:\nstreamed:\n%s\nwhole:\n%s", streamed.String(), whole.String())
			}
			t.Fatalf("compact streamed output differs from whole-document encoding:\nstreamed:\n%s\nwhole:\n%s", streamed.String(), whole.String())
		}
	}
}

func TestWriteJSONIsMinifiedByDefault(t *testing.T) {
	var out bytes.Buffer
	report := &model.Report{SchemaVersion: "test", Tool: model.ToolInfo{Name: "golem", Version: "test"}, Runtime: model.RuntimeInfo{}, Options: model.AnalysisOptions{}, Stats: model.Stats{}}
	if err := Write(&out, report, FormatJSON, false); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "\n  \"") {
		t.Fatalf("expected compact json output without indentation, got %q", text)
	}
	if !strings.HasPrefix(text, "{\"") {
		t.Fatalf("expected compact json output, got %q", text)
	}
}

func TestWriteJSONPrettyIndents(t *testing.T) {
	var out bytes.Buffer
	report := &model.Report{SchemaVersion: "test", Tool: model.ToolInfo{Name: "golem", Version: "test"}, Runtime: model.RuntimeInfo{}, Options: model.AnalysisOptions{}, Stats: model.Stats{}}
	if err := Write(&out, report, FormatJSON, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\n  \"") {
		t.Fatalf("expected indented json output with --pretty, got %q", out.String())
	}
}
