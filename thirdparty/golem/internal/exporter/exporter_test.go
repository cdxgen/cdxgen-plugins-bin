package exporter

import (
	"bytes"
	"encoding/json"
	"reflect"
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

// fullyPopulatedReport sets every member of every struct the JSON walker
// walks field by field, so the equality tests below cover each member's name,
// omitempty handling and indentation. Slice members hold one element and map
// members one entry; their contents are encoded whole. Strings carry <, > and
// & so a change in HTML escaping shows up. TestFullyPopulatedReportSetsEveryField
// fails when the model gains a member this fixture leaves at its zero value.
func fullyPopulatedReport() *model.Report {
	return &model.Report{
		Tool: model.ToolInfo{
			Name:        "name <&>",
			Version:     "version <&>",
			Description: "description <&>",
		},
		Runtime: model.RuntimeInfo{
			GOOS:            "goos <&>",
			GOARCH:          "goarch <&>",
			GoVersion:       "goVersion <&>",
			LanguageVersion: "languageVersion <&>",
			Goroot:          "goroot <&>",
			WorkingDir:      "workingDir <&>",
			NetworkMode:     "networkMode <&>",
			ModFlag:         "modFlag <&>",
			Overlay:         "overlay <&>",
			BuildSettings:   true,
			ModulesComplete: true,
			CgoEnabled:      true,
			CgoOnlyImports:  []string{"cgoOnlyImports <&>"},
			Patterns:        []string{"e<&>"},
			BuildTags:       []string{"e<&>"},
			Tests:           true,
			GoExperiment:    "goExperiment <&>",
			TargetGOOS:      "targetGoos <&>",
			TargetGOARCH:    "targetGoarch <&>",
		},
		Options: model.AnalysisOptions{
			Directory:                       "directory <&>",
			NoRecurse:                       true,
			IncludeAllFlows:                 true,
			Patterns:                        []string{"e<&>"},
			BuildTags:                       []string{"e<&>"},
			Tests:                           true,
			IncludeStdlib:                   true,
			IncludeLocal:                    true,
			CallGraphMode:                   "callGraphMode <&>",
			Roots:                           []string{"e<&>"},
			DataFlowMode:                    "dataFlowMode <&>",
			DataFlowCallGraphMode:           "dataFlowCallGraphMode <&>",
			DataFlowPacks:                   []string{"e<&>"},
			DataFlowWorkers:                 34,
			DataFlowLargeRepoFunctions:      35,
			DataFlowMaxFunctionInstructions: 36,
			DataFlowMaxTraceNodes:           37,
			DataFlowMaxTraceEdges:           38,
			DataFlowSkipGenerated:           true,
			DataFlowSkipTests:               true,
			DependencyDetail:                "dependencyDetail <&>",
			MaxProcs:                        42,
			MemoryLimitBytes:                43,
			IncludeSSA:                      true,
			IncludeSources:                  true,
		},
		RootModules:          []model.Module{model.Module{Path: "path <&>"}},
		Modules:              []model.Module{model.Module{Path: "path <&>"}},
		Packages:             []model.PackageEvidence{model.PackageEvidence{ID: "id <&>"}},
		Files:                []model.FileEvidence{model.FileEvidence{Path: "path <&>"}},
		Imports:              []model.ImportUsage{model.ImportUsage{Path: "path <&>"}},
		Declarations:         []model.Declaration{model.Declaration{ID: "id <&>"}},
		Usages:               []model.LibraryUsage{model.LibraryUsage{ID: "id <&>"}},
		BuildDirectives:      []model.BuildDirective{model.BuildDirective{Kind: "kind <&>"}},
		NativeArtifacts:      []model.NativeArtifact{model.NativeArtifact{Path: "path <&>"}},
		NativeBoundary:       []model.NativeCall{model.NativeCall{ID: "id <&>"}},
		BuildShapeDeltas:     []model.BuildShapeDelta{model.BuildShapeDelta{Path: "path <&>"}},
		APIEndpoints:         []model.APIEndpoint{model.APIEndpoint{ID: "id <&>"}},
		ExternalURLs:         []model.ExternalURL{model.ExternalURL{ID: "id <&>"}},
		Services:             []model.ServiceEvidence{model.ServiceEvidence{ID: "id <&>"}},
		SecuritySignals:      []model.SecuritySignal{model.SecuritySignal{ID: "id <&>"}},
		MemorySafetyFindings: []model.MemorySafetyFinding{model.MemorySafetyFinding{RuleID: "GOLEM-MS-PTR-001", CWE: 119, Kind: "uintptr-roundtrip-through-memory", Severity: "high", Confidence: "high", Message: "message <&>", File: "file <&>", Line: 34, Column: 3, Function: "function <&>", Flow: []model.MemorySafetyFlowStep{model.MemorySafetyFlowStep{File: "file <&>", Line: 34, Column: 3, Role: "convert-back", Note: "unsafe.Pointer"}}, Fingerprint: "fingerprint01", UsageScopes: []string{"runtime"}}},
		Crypto: &model.CryptoEvidence{
			Libraries:  []model.CryptoLibrary{model.CryptoLibrary{ID: "id <&>"}},
			Assets:     []model.CryptoAsset{model.CryptoAsset{ID: "id <&>"}},
			Operations: []model.CryptoOperation{model.CryptoOperation{ID: "id <&>"}},
			Materials:  []model.CryptoMaterial{model.CryptoMaterial{ID: "id <&>"}},
			Protocols:  []model.CryptoProtocol{model.CryptoProtocol{ID: "id <&>"}},
			Findings:   []model.CryptoFinding{model.CryptoFinding{ID: "id <&>"}},
			Properties: map[string]string{"key": "value <&>"},
		},
		DataFlow: &model.DataFlowEvidence{
			Engine: "engine <&>",
			Mode:   "mode <&>",
			Nodes:  []model.DataFlowNode{model.DataFlowNode{ID: "id <&>"}},
			Edges:  []model.DataFlowEdge{model.DataFlowEdge{ID: "id <&>"}},
			Slices: []model.DataFlowSlice{model.DataFlowSlice{ID: "id <&>"}},
			Patterns: &model.DataFlowPatternSet{
				Sources:      []model.DataFlowPattern{model.DataFlowPattern{Target: "target <&>"}},
				Sinks:        []model.DataFlowPattern{model.DataFlowPattern{Target: "target <&>"}},
				Passthroughs: []model.DataFlowPattern{model.DataFlowPattern{Target: "target <&>"}},
				Sanitizers:   []model.DataFlowPattern{model.DataFlowPattern{Target: "target <&>"}},
				Packs:        []string{"e<&>"},
			},
			Summaries:   []model.DataFlowMethodSummary{model.DataFlowMethodSummary{FunctionID: "functionid <&>"}},
			Diagnostics: []model.Diagnostic{model.Diagnostic{PackageID: "packageid <&>"}},
			Stats: model.DataFlowStats{
				SourceCount:            87,
				SinkCount:              88,
				SliceCount:             89,
				NodeCount:              90,
				EdgeCount:              91,
				SummaryCount:           92,
				CandidateFunctionCount: 93,
				FunctionCount:          94,
				SkippedFunctionCount:   95,
				InstructionCount:       96,
				WorkerCount:            97,
				ElapsedMillis:          98,
				Truncated:              true,
				TruncationReasons:      []string{"e<&>"},
				UniqueFlowCount:        101,
				DuplicateSliceCount:    102,
				DuplicateGroupCount:    103,
				MaxPathLength:          104,
				AveragePathLength:      1.5,
				SanitizedSliceCount:    106,
			},
			SliceReachability: &model.DataFlowSliceReachability{
				Status:                    "status <&>",
				Reason:                    "reason <&>",
				Algorithm:                 "algorithm <&>",
				RootKinds:                 []string{"e<&>"},
				ReachablePackages:         []string{"e<&>"},
				ReachableStandardPackages: []string{"e<&>"},
				RootCount:                 114,
				RootedSliceCount:          115,
				UnrootedSliceCount:        116,
			},
		},
		SupplyChain: &model.SupplyChainEvidence{
			GoDirectiveVersion:     "goDirectiveVersion <&>",
			ToolchainDirective:     "toolchainDirective <&>",
			GoWorkPresent:          true,
			WorkspaceModuleCount:   122,
			VendorDirectoryPresent: true,
			VendorModuleCount:      124,
			Replaces:               []model.GoModDirective{model.GoModDirective{Kind: "kind <&>"}},
			Excludes:               []model.GoModDirective{model.GoModDirective{Kind: "kind <&>"}},
			Modules:                []model.ModuleCompliance{model.ModuleCompliance{Path: "path <&>"}},
			Properties:             map[string]string{"key": "value <&>"},
		},
		Cgo: &model.CgoEvidence{
			Mode:                     "mode <&>",
			ToolchainVersion:         "toolchainVersion <&>",
			ToolchainPatched:         true,
			EnvOverrideNames:         []string{"e<&>"},
			PackageCount:             135,
			FileCount:                136,
			DirectiveCount:           137,
			RiskyFlagCount:           138,
			RiskyFlags:               []string{"e<&>"},
			RiskCategories:           []string{"e<&>"},
			PkgConfigCount:           141,
			SysoCount:                142,
			SysoInvalidCount:         143,
			UnloadedPackageCount:     144,
			Packages:                 []model.CgoPackageSummary{model.CgoPackageSummary{PackagePath: "packagepath <&>"}},
			UntypedPointerCheckCount: 146,
			UnpinnedReachableCount:   147,
			CallSites:                []model.NativeCallSite{model.NativeCallSite{ID: "id <&>"}},
			GocheckDisabled:          true,
			GocheckEnvDisabled:       true,
			GocheckFileDisabledCount: 151,
			Gocheck2Enabled:          true,
		},
		CallGraph: &model.CallGraph{
			Mode:      "mode <&>",
			Algorithm: "algorithm <&>",
			Roots:     []model.CallGraphRoot{model.CallGraphRoot{ID: "id <&>"}},
			Reachability: &model.ReachabilityInfo{
				Nodes: []model.ReachableNode{model.ReachableNode{NodeID: "nodeid <&>"}},
				Paths: []model.WitnessPath{model.WitnessPath{Symbol: "symbol <&>"}},
			},
			Nodes:        []model.CallGraphNode{model.CallGraphNode{ID: "id <&>"}},
			Edges:        []model.CallGraphEdge{model.CallGraphEdge{ID: "id <&>"}},
			LiteralNodes: []model.CallGraphNode{model.CallGraphNode{ID: "id <&>"}},
			LiteralEdges: []model.CallGraphEdge{model.CallGraphEdge{ID: "id <&>"}},
			Diagnostics:  []model.Diagnostic{model.Diagnostic{PackageID: "packageid <&>"}},
			Stats: model.GraphStats{
				NodeCount: 166,
				EdgeCount: 167,
			},
		},
		Diagnostics: []model.Diagnostic{model.Diagnostic{PackageID: "packageid <&>"}},
		Stats: model.Stats{
			PackageCount:             170,
			ModuleCount:              171,
			FileCount:                172,
			GeneratedFileCount:       173,
			ImportCount:              174,
			DeclarationCount:         175,
			UsageCount:               176,
			RuntimeUsageCount:        177,
			TestUsageCount:           178,
			BenchmarkUsageCount:      179,
			FuzzUsageCount:           180,
			ExampleUsageCount:        181,
			BuildDirectiveCount:      182,
			NativeArtifactCount:      183,
			NativeBoundaryCount:      184,
			BuildShapeDeltaCount:     185,
			APIEndpointCount:         186,
			ExternalURLCount:         187,
			ServiceCount:             188,
			SecuritySignalCount:      189,
			GoModReplaceCount:        190,
			GoModExcludeCount:        191,
			VendorModuleCount:        192,
			WorkspaceModuleCount:     193,
			PrivateModuleHintCount:   194,
			LicenseFileModuleCount:   195,
			CryptoLibraryCount:       196,
			CryptoAssetCount:         197,
			CryptoOperationCount:     198,
			CryptoMaterialCount:      199,
			CryptoProtocolCount:      200,
			CryptoFindingCount:       201,
			DataFlowSourceCount:      202,
			DataFlowSinkCount:        203,
			DataFlowSliceCount:       204,
			CgoPackageCount:          205,
			CgoDirectiveCount:        206,
			CgoRiskyFlagCount:        207,
			CgoUnloadedPackageCount:  208,
			MemorySafetyFindingCount: 210,
			DiagnosticCount:          209,
		},
	}
}

// TestFullyPopulatedReportSetsEveryField walks the fixture the way the JSON
// walker does and fails on any exported member left at its zero value: an
// omitempty member at its zero value is never written, so the equality tests
// could not tell whether the walker handles it.
func TestFullyPopulatedReportSetsEveryField(t *testing.T) {
	var check func(v reflect.Value, path string)
	check = func(v reflect.Value, path string) {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return
		}
		if _, ok := streamFields(v.Type()); !ok {
			t.Errorf("%s: %s is encoded whole by the walker; the report model is expected to be walked field by field", path, v.Type())
			return
		}
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			if !field.IsExported() || field.Tag.Get("json") == "-" {
				continue
			}
			name := path + "." + field.Name
			fv := v.Field(i)
			if fv.IsZero() {
				t.Errorf("%s is at its zero value; set it in fullyPopulatedReport", name)
				continue
			}
			check(fv, name)
		}
	}
	check(reflect.ValueOf(fullyPopulatedReport()), "Report")
}

// wholeDocument is the reference the streamed output must match: one
// json.Encoder over the whole value.
func wholeDocument(t *testing.T, v any, pretty bool, escapeHTML bool) string {
	t.Helper()
	var whole bytes.Buffer
	enc := json.NewEncoder(&whole)
	enc.SetEscapeHTML(escapeHTML)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return whole.String()
}

// TestWriteJSONMatchesWholeDocumentEncoding pins the streaming renderer to
// the bytes a whole-document marshalling produces, with HTML escaping off as
// the report has always been written, for a fully populated report and for
// one with every optional member left out.
func TestWriteJSONMatchesWholeDocumentEncoding(t *testing.T) {
	reports := map[string]*model.Report{
		"full":    fullyPopulatedReport(),
		"minimal": {},
		"empty-slices": {
			RootModules: []model.Module{},
			CallGraph:   &model.CallGraph{Nodes: []model.CallGraphNode{}},
			DataFlow:    &model.DataFlowEvidence{},
		},
	}
	for name, report := range reports {
		for _, pretty := range []bool{false, true} {
			var streamed bytes.Buffer
			if err := Write(&streamed, report, FormatJSON, pretty); err != nil {
				t.Fatal(err)
			}
			if want := wholeDocument(t, report, pretty, false); streamed.String() != want {
				t.Fatalf("%s (pretty=%v): streamed output differs from whole-document encoding:\nstreamed:\n%s\nwhole:\n%s", name, pretty, streamed.String(), want)
			}
		}
	}
}

type walkerLeaf struct {
	A string `json:"a"`
}

type walkerMarshaler struct {
	Value string `json:"value"`
}

func (m walkerMarshaler) MarshalJSON() ([]byte, error) {
	return json.Marshal("custom:" + m.Value)
}

type walkerPointerMarshaler struct {
	Value string `json:"value"`
}

func (m *walkerPointerMarshaler) MarshalJSON() ([]byte, error) {
	return json.Marshal("pointer:" + m.Value)
}

type walkerText struct {
	Value string
}

func (m walkerText) MarshalText() ([]byte, error) {
	return []byte("text:" + m.Value), nil
}

type walkerEmbedded struct {
	walkerLeaf
	B string `json:"b"`
}

type walkerOptions struct {
	Quoted  int        `json:"quoted,string"`
	Zero    walkerLeaf `json:"zero,omitzero"`
	Present string     `json:"present"`
}

type walkerDuplicate struct {
	First  string `json:"Second"`
	Second string
	Other  string `json:"other"`
}

type walkerShapes struct {
	Plain        string                   `json:"plain"`
	Untagged     string                   ``
	Skipped      string                   `json:"-"`
	Dash         string                   `json:"-,"`
	BadName      string                   `json:"bad'name"`
	OnlyOptions  int                      `json:",omitempty"`
	unexported   string                   //nolint:unused
	NilSlice     []string                 `json:"nilSlice"`
	EmptySlice   []string                 `json:"emptySlice"`
	OmitNil      []string                 `json:"omitNil,omitempty"`
	Bytes        []byte                   `json:"bytes"`
	Array        [2]int                   `json:"array"`
	Map          map[string]int           `json:"map"`
	NilMap       map[string]int           `json:"nilMap"`
	Any          any                      `json:"any"`
	NilPointer   *walkerLeaf              `json:"nilPointer"`
	OmitPointer  *walkerLeaf              `json:"omitPointer,omitempty"`
	Pointer      *walkerLeaf              `json:"pointer"`
	ZeroStruct   walkerLeaf               `json:"zeroStruct,omitempty"`
	Leaves       []walkerLeaf             `json:"leaves"`
	LeafPointers []*walkerLeaf            `json:"leafPointers"`
	Marshaler    walkerMarshaler          `json:"marshaler"`
	PtrMarshaler walkerPointerMarshaler   `json:"ptrMarshaler"`
	PtrMarshals  []walkerPointerMarshaler `json:"ptrMarshals"`
	Text         walkerText               `json:"text"`
	TextKeys     map[walkerText]int       `json:"textKeys"`
	Embedded     walkerEmbedded           `json:"embedded"`
	Options      walkerOptions            `json:"options"`
	Duplicate    walkerDuplicate          `json:"duplicate"`
	Nested       *walkerShapes            `json:"nested,omitempty"`
	HTML         string                   `json:"html<&>"`
	Float        float64                  `json:"float"`
	False        bool                     `json:"false,omitempty"`
}

// TestJSONStreamMatchesEncoderOnEdgeCases covers the encoding/json rules the
// walker reproduces itself (tag names, omitempty, nil versus empty slices,
// nesting) and the values it hands to encoding/json whole (byte slices,
// arrays, maps, interfaces, custom marshalling, embedded fields, tag options
// other than omitempty, duplicate names), with HTML escaping on and off.
func TestJSONStreamMatchesEncoderOnEdgeCases(t *testing.T) {
	value := &walkerShapes{
		Plain:        "p",
		Untagged:     "u",
		Skipped:      "s",
		Dash:         "d",
		BadName:      "b",
		EmptySlice:   []string{},
		Bytes:        []byte("bytes"),
		Array:        [2]int{1, 2},
		Map:          map[string]int{"b": 2, "a": 1},
		Any:          map[string]any{"x": []int{1}},
		Pointer:      &walkerLeaf{A: "x"},
		Leaves:       []walkerLeaf{{A: "1"}, {A: "2"}},
		LeafPointers: []*walkerLeaf{{A: "1"}, nil},
		Marshaler:    walkerMarshaler{Value: "m"},
		PtrMarshaler: walkerPointerMarshaler{Value: "pm"},
		PtrMarshals:  []walkerPointerMarshaler{{Value: "e"}},
		Text:         walkerText{Value: "t"},
		TextKeys:     map[walkerText]int{{Value: "k"}: 1},
		Embedded:     walkerEmbedded{walkerLeaf: walkerLeaf{A: "inner"}, B: "outer"},
		Options:      walkerOptions{Quoted: 7, Present: "here"},
		Duplicate:    walkerDuplicate{First: "1", Second: "2", Other: "o"},
		Nested:       &walkerShapes{Plain: "nested", Leaves: []walkerLeaf{{A: "n"}}},
		HTML:         "<script>&</script>",
		Float:        1e21,
	}
	for _, escapeHTML := range []bool{false, true} {
		for _, pretty := range []bool{false, true} {
			var streamed bytes.Buffer
			if err := writeJSONStream(&streamed, value, pretty, escapeHTML); err != nil {
				t.Fatal(err)
			}
			if want := wholeDocument(t, value, pretty, escapeHTML); streamed.String() != want {
				t.Fatalf("escapeHTML=%v pretty=%v: streamed output differs from whole-document encoding:\nstreamed:\n%s\nwhole:\n%s", escapeHTML, pretty, streamed.String(), want)
			}
		}
	}
}

func TestWriteJSONIsMinifiedByDefault(t *testing.T) {
	var out bytes.Buffer
	report := &model.Report{Tool: model.ToolInfo{Name: "golem", Version: "test"}, Runtime: model.RuntimeInfo{}, Options: model.AnalysisOptions{}, Stats: model.Stats{}}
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
	report := &model.Report{Tool: model.ToolInfo{Name: "golem", Version: "test"}, Runtime: model.RuntimeInfo{}, Options: model.AnalysisOptions{}, Stats: model.Stats{}}
	if err := Write(&out, report, FormatJSON, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\n  \"") {
		t.Fatalf("expected indented json output with --pretty, got %q", out.String())
	}
}
