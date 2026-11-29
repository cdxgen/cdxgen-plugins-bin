package exporter

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

type Format string
type DataFlowGraphFormat string

const (
	FormatJSON      Format              = "json"
	FormatGraphML   Format              = "graphml"
	FormatGEXF      Format              = "gexf"
	DataFlowGraphML DataFlowGraphFormat = "graphml"
	DataFlowGEXF    DataFlowGraphFormat = "gexf"
)

func ParseFormat(value string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "json":
		return FormatJSON, nil
	case "graphml", "graph-ml":
		return FormatGraphML, nil
	case "gexf":
		return FormatGEXF, nil
	default:
		return "", fmt.Errorf("unsupported format %q: expected json, graphml, or gexf", value)
	}
}

func ParseDataFlowGraphFormat(value string) (DataFlowGraphFormat, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "graphml", "graph-ml":
		return DataFlowGraphML, nil
	case "gexf":
		return DataFlowGEXF, nil
	default:
		return "", fmt.Errorf("unsupported data-flow graph format %q: expected graphml or gexf", value)
	}
}

// Write renders a report to w. The JSON and XML renderers stream: they write
// the document out piece by piece rather than marshalling it into one buffer
// first, because a whole-program report with its call graph and data-flow
// evidence reaches hundreds of MB and a single in-memory copy of it doubled
// the peak alongside the report itself.
func Write(w io.Writer, report *model.Report, format Format, pretty bool) error {
	switch format {
	case FormatJSON:
		return writeReportJSON(w, report, pretty)
	case FormatGraphML:
		return GraphML(w, report.CallGraph)
	case FormatGEXF:
		return GEXF(w, report.CallGraph)
	default:
		return fmt.Errorf("unsupported export format %q", format)
	}
}

// DataFlowGraph renders the data-flow evidence as GraphML or GEXF straight to
// w, one node and edge at a time.
func DataFlowGraph(w io.Writer, df *model.DataFlowEvidence, format DataFlowGraphFormat) error {
	switch format {
	case DataFlowGEXF:
		return DataFlowGEXFGraph(w, df)
	default:
		return DataFlowGraphMLGraph(w, df)
	}
}

// errorWriter records the first write failure and lets the rest through to a
// sink, so the per-attribute XML helpers can stay plain writes and the
// renderer reports the failure once at the end.
type errorWriter struct {
	w     io.Writer
	first error
}

func (e *errorWriter) Write(p []byte) (int, error) {
	if e.first != nil {
		return len(p), nil
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.first = err
	}
	return n, err
}

// encodeIndent marshals v exactly as an encoder would place it nested at the
// given depth: two-space indentation with pretty on, lines carrying depth
// times the indent as their prefix, the first line carrying none so the
// value sits inline after its key. escapeHTML selects the HTML escaping the
// destination document uses: the report JSON turns it off, SARIF keeps the
// encoding default on. The result excludes the trailing newline
// json.Encoder appends.
func encodeIndent(v any, depth int, pretty bool, escapeHTML bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if !escapeHTML {
		enc.SetEscapeHTML(false)
	}
	if pretty {
		enc.SetIndent(strings.Repeat("  ", depth), "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// jsonFields writes a JSON object field by field in the order the struct
// declares its members, which is the order encoding/json uses for structs.
// Values pass through encodeIndent, so the bytes match a whole-document
// marshalling of the same value.
type jsonFields struct {
	w      io.Writer
	pretty bool
	depth  int
	wrote  bool
}

func newJSONFields(w io.Writer, pretty bool) *jsonFields {
	return &jsonFields{w: w, pretty: pretty}
}

func indentFor(depth int) string {
	return strings.Repeat("  ", depth)
}

// key starts the member `name`. The object itself sits at indent depth, so
// encoding/json prints its keys one indent deeper, and prints nothing but the
// colon in compact mode.
func (f *jsonFields) key(name string) error {
	if f.wrote {
		if _, err := io.WriteString(f.w, ","); err != nil {
			return err
		}
	}
	f.wrote = true
	if f.pretty {
		if _, err := fmt.Fprintf(f.w, "\n%s\"%s\": ", indentFor(f.depth+1), name); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(f.w, "\"%s\":", name); err != nil {
		return err
	}
	return nil
}

// val writes a complete value (a small object, string, number or bool).
func (f *jsonFields) val(v any) error {
	b, err := encodeIndent(v, f.depth+1, f.pretty, false)
	if err != nil {
		return err
	}
	_, err = f.w.Write(b)
	return err
}

// array starts a streamed array. The caller writes each element through the
// returned writer and closes it with end. An empty array writes as `[]`.
func (f *jsonFields) array() (*jsonArray, error) {
	if _, err := io.WriteString(f.w, "["); err != nil {
		return nil, err
	}
	return &jsonArray{w: f.w, pretty: f.pretty, depth: f.depth + 2}, nil
}

// object starts a streamed nested object. The caller writes its fields
// through the returned writer and closes it with end.
func (f *jsonFields) object() (*jsonFields, error) {
	if _, err := io.WriteString(f.w, "{"); err != nil {
		return nil, err
	}
	return &jsonFields{w: f.w, pretty: f.pretty, depth: f.depth + 1}, nil
}

func (f *jsonFields) end() error {
	if !f.wrote {
		_, err := io.WriteString(f.w, "{}")
		return err
	}
	if f.pretty {
		if _, err := fmt.Fprintf(f.w, "\n%s}", indentFor(f.depth)); err != nil {
			return err
		}
	} else if _, err := io.WriteString(f.w, "}"); err != nil {
		return err
	}
	return nil
}

// jsonArray streams the elements of one array. Elements separate the way
// encoding/json separates them: a comma, then with pretty on a newline at the
// element indent.
type jsonArray struct {
	w      io.Writer
	pretty bool
	depth  int
	wrote  bool
}

// elem writes one element. The element has already been rendered by the
// caller; b holds its exact bytes at this array's element depth.
func (a *jsonArray) elem(v any) error {
	if a.wrote {
		if _, err := io.WriteString(a.w, ","); err != nil {
			return err
		}
	}
	a.wrote = true
	b, err := encodeIndent(v, a.depth, a.pretty, false)
	if err != nil {
		return err
	}
	if a.pretty {
		if _, err := fmt.Fprintf(a.w, "\n%s", indentFor(a.depth)); err != nil {
			return err
		}
	}
	_, err = a.w.Write(b)
	return err
}

func (a *jsonArray) end() error {
	if !a.wrote {
		_, err := io.WriteString(a.w, "]")
		return err
	}
	if a.pretty {
		if _, err := fmt.Fprintf(a.w, "\n%s]", indentFor(a.depth-1)); err != nil {
			return err
		}
	} else if _, err := io.WriteString(a.w, "]"); err != nil {
		return err
	}
	return nil
}

// writeReportJSON renders the report. The top-level arrays of the report and
// the node and edge arrays of the call graph and the data-flow evidence are
// the parts that grow with the analyzed code, so they are written one element
// at a time; the smaller evidence objects (crypto, supply chain, cgo, the
// pattern set) encode as whole values, which costs a transient buffer the
// size of that one object.
func writeReportJSON(w io.Writer, report *model.Report, pretty bool) error {
	if report == nil {
		return fmt.Errorf("nil report")
	}
	if _, err := io.WriteString(w, "{"); err != nil {
		return err
	}
	f := newJSONFields(w, pretty)
	if err := f.key("schemaVersion"); err != nil {
		return err
	}
	if err := f.val(report.SchemaVersion); err != nil {
		return err
	}
	if err := f.key("tool"); err != nil {
		return err
	}
	if err := f.val(report.Tool); err != nil {
		return err
	}
	if err := f.key("runtime"); err != nil {
		return err
	}
	if err := f.val(report.Runtime); err != nil {
		return err
	}
	if err := f.key("options"); err != nil {
		return err
	}
	if err := f.val(report.Options); err != nil {
		return err
	}
	if err := writeStringArray(f, "rootModules", pretty, len(report.RootModules), func(i int) (any, error) {
		return report.RootModules[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "modules", pretty, len(report.Modules), func(i int) (any, error) {
		return report.Modules[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "packages", pretty, len(report.Packages), func(i int) (any, error) {
		return report.Packages[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "files", pretty, len(report.Files), func(i int) (any, error) {
		return report.Files[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "imports", pretty, len(report.Imports), func(i int) (any, error) {
		return report.Imports[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "declarations", pretty, len(report.Declarations), func(i int) (any, error) {
		return report.Declarations[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "usages", pretty, len(report.Usages), func(i int) (any, error) {
		return report.Usages[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "buildDirectives", pretty, len(report.BuildDirectives), func(i int) (any, error) {
		return report.BuildDirectives[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "nativeArtifacts", pretty, len(report.NativeArtifacts), func(i int) (any, error) {
		return report.NativeArtifacts[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "nativeBoundary", pretty, len(report.NativeBoundary), func(i int) (any, error) {
		return report.NativeBoundary[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "buildShapeDeltas", pretty, len(report.BuildShapeDeltas), func(i int) (any, error) {
		return report.BuildShapeDeltas[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "apiEndpoints", pretty, len(report.APIEndpoints), func(i int) (any, error) {
		return report.APIEndpoints[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "externalUrls", pretty, len(report.ExternalURLs), func(i int) (any, error) {
		return report.ExternalURLs[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "services", pretty, len(report.Services), func(i int) (any, error) {
		return report.Services[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(f, "securitySignals", pretty, len(report.SecuritySignals), func(i int) (any, error) {
		return report.SecuritySignals[i], nil
	}); err != nil {
		return err
	}
	if report.Crypto != nil {
		if err := f.key("crypto"); err != nil {
			return err
		}
		if err := f.val(*report.Crypto); err != nil {
			return err
		}
	}
	if report.DataFlow != nil {
		if err := f.key("dataFlow"); err != nil {
			return err
		}
		if err := writeDataFlow(f, report.DataFlow); err != nil {
			return err
		}
	}
	if report.SupplyChain != nil {
		if err := f.key("supplyChain"); err != nil {
			return err
		}
		if err := f.val(*report.SupplyChain); err != nil {
			return err
		}
	}
	if report.Cgo != nil {
		if err := f.key("cgo"); err != nil {
			return err
		}
		if err := f.val(*report.Cgo); err != nil {
			return err
		}
	}
	if report.CallGraph != nil {
		if err := f.key("callGraph"); err != nil {
			return err
		}
		if err := writeCallGraph(f, report.CallGraph); err != nil {
			return err
		}
	}
	if err := writeStringArray(f, "diagnostics", pretty, len(report.Diagnostics), func(i int) (any, error) {
		return report.Diagnostics[i], nil
	}); err != nil {
		return err
	}
	if err := f.key("stats"); err != nil {
		return err
	}
	if err := f.val(report.Stats); err != nil {
		return err
	}
	if err := f.end(); err != nil {
		return err
	}
	// json.Encoder finishes every document with a newline; keep it.
	_, err := io.WriteString(w, "\n")
	return err
}

// writeStringArray streams one slice field with omitempty semantics: an empty
// slice is omitted entirely, exactly as encoding/json omits it.
func writeStringArray(
	f *jsonFields,
	name string,
	pretty bool,
	n int,
	item func(i int) (any, error),
) error {
	if n == 0 {
		return nil
	}
	if err := f.key(name); err != nil {
		return err
	}
	a, err := f.array()
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		v, err := item(i)
		if err != nil {
			return err
		}
		if err := a.elem(v); err != nil {
			return err
		}
	}
	return a.end()
}

func writeCallGraph(f *jsonFields, graph *model.CallGraph) error {
	g, err := f.object()
	if err != nil {
		return err
	}
	if err := g.key("mode"); err != nil {
		return err
	}
	if err := g.val(graph.Mode); err != nil {
		return err
	}
	if graph.Algorithm != "" {
		if err := g.key("algorithm"); err != nil {
			return err
		}
		if err := g.val(graph.Algorithm); err != nil {
			return err
		}
	}
	if err := writeStringArray(g, "roots", g.pretty, len(graph.Roots), func(i int) (any, error) {
		return graph.Roots[i], nil
	}); err != nil {
		return err
	}
	if graph.Reachability != nil {
		if err := g.key("reachability"); err != nil {
			return err
		}
		r, err := g.object()
		if err != nil {
			return err
		}
		if err := writeStringArray(r, "nodes", r.pretty, len(graph.Reachability.Nodes), func(i int) (any, error) {
			return graph.Reachability.Nodes[i], nil
		}); err != nil {
			return err
		}
		if err := writeStringArray(r, "paths", r.pretty, len(graph.Reachability.Paths), func(i int) (any, error) {
			return graph.Reachability.Paths[i], nil
		}); err != nil {
			return err
		}
		if err := r.end(); err != nil {
			return err
		}
	}
	if err := writeStringArray(g, "nodes", g.pretty, len(graph.Nodes), func(i int) (any, error) {
		return graph.Nodes[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(g, "edges", g.pretty, len(graph.Edges), func(i int) (any, error) {
		return graph.Edges[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(g, "diagnostics", g.pretty, len(graph.Diagnostics), func(i int) (any, error) {
		return graph.Diagnostics[i], nil
	}); err != nil {
		return err
	}
	if err := g.key("stats"); err != nil {
		return err
	}
	if err := g.val(graph.Stats); err != nil {
		return err
	}
	return g.end()
}

func writeDataFlow(f *jsonFields, df *model.DataFlowEvidence) error {
	d, err := f.object()
	if err != nil {
		return err
	}
	if df.Engine != "" {
		if err := d.key("engine"); err != nil {
			return err
		}
		if err := d.val(df.Engine); err != nil {
			return err
		}
	}
	if err := d.key("mode"); err != nil {
		return err
	}
	if err := d.val(df.Mode); err != nil {
		return err
	}
	if err := writeStringArray(d, "nodes", d.pretty, len(df.Nodes), func(i int) (any, error) {
		return df.Nodes[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(d, "edges", d.pretty, len(df.Edges), func(i int) (any, error) {
		return df.Edges[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(d, "slices", d.pretty, len(df.Slices), func(i int) (any, error) {
		return df.Slices[i], nil
	}); err != nil {
		return err
	}
	if df.Patterns != nil {
		if err := d.key("patterns"); err != nil {
			return err
		}
		if err := d.val(*df.Patterns); err != nil {
			return err
		}
	}
	if err := writeStringArray(d, "summaries", d.pretty, len(df.Summaries), func(i int) (any, error) {
		return df.Summaries[i], nil
	}); err != nil {
		return err
	}
	if err := writeStringArray(d, "diagnostics", d.pretty, len(df.Diagnostics), func(i int) (any, error) {
		return df.Diagnostics[i], nil
	}); err != nil {
		return err
	}
	if err := d.key("stats"); err != nil {
		return err
	}
	if err := d.val(df.Stats); err != nil {
		return err
	}
	if df.SliceReachability != nil {
		if err := d.key("sliceReachability"); err != nil {
			return err
		}
		if err := d.val(*df.SliceReachability); err != nil {
			return err
		}
	}
	return d.end()
}

// GraphML renders the call graph as GraphML straight to w, one node and edge
// at a time.
func GraphML(w io.Writer, graph *model.CallGraph) error {
	e := &errorWriter{w: w}
	w = e
	if _, err := io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n"); err != nil {
		return err
	}
	keys := []string{"label", "kind", "packagePath", "packageName", "purl", "standard", "local", "external", "signature", "receiver"}
	for _, key := range keys {
		if err := writef(w, "  <key id=\"%s\" for=\"node\" attr.name=\"%s\" attr.type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	edgeKeys := []string{"callType", "static", "location", "sourceName", "targetName", "sourcePurl", "sinkPurl", "purls"}
	for _, key := range edgeKeys {
		if err := writef(w, "  <key id=\"%s\" for=\"edge\" attr.name=\"%s\" attr.type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "  <graph id=\"callgraph\" edgedefault=\"directed\">\n"); err != nil {
		return err
	}
	if graph != nil {
		nodes := append([]model.CallGraphNode{}, graph.Nodes...)
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
		for _, node := range nodes {
			if err := writef(w, "    <node id=\"%s\">\n", xmlEscape(node.ID)); err != nil {
				return err
			}
			graphMLData(w, "label", firstNonEmpty(node.Label, node.Name))
			graphMLData(w, "kind", node.Kind)
			graphMLData(w, "packagePath", node.PackagePath)
			graphMLData(w, "packageName", node.PackageName)
			graphMLData(w, "purl", node.PURL)
			graphMLData(w, "standard", fmt.Sprint(node.Standard))
			graphMLData(w, "local", fmt.Sprint(node.Local))
			graphMLData(w, "external", fmt.Sprint(node.External))
			graphMLData(w, "signature", node.Signature)
			graphMLData(w, "receiver", node.Receiver)
			if _, err := io.WriteString(w, "    </node>\n"); err != nil {
				return err
			}
		}
		edges := append([]model.CallGraphEdge{}, graph.Edges...)
		sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
		for _, edge := range edges {
			if err := writef(w, "    <edge id=\"%s\" source=\"%s\" target=\"%s\">\n", xmlEscape(edge.ID), xmlEscape(edge.SourceID), xmlEscape(edge.TargetID)); err != nil {
				return err
			}
			graphMLData(w, "callType", edge.CallType)
			graphMLData(w, "static", fmt.Sprint(edge.Static))
			graphMLData(w, "location", formatLocation(edge.Position))
			graphMLData(w, "sourceName", edge.SourceName)
			graphMLData(w, "targetName", edge.TargetName)
			graphMLData(w, "sourcePurl", edge.SourcePURL)
			graphMLData(w, "sinkPurl", edge.SinkPURL)
			graphMLData(w, "purls", strings.Join(edge.PURLs, ","))
			if _, err := io.WriteString(w, "    </edge>\n"); err != nil {
				return err
			}
		}
	}
	if _, err := io.WriteString(w, "  </graph>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "</graphml>\n"); err != nil {
		return err
	}
	return e.first
}

// GEXF renders the call graph as GEXF straight to w, one node and edge at a
// time.
func GEXF(w io.Writer, graph *model.CallGraph) error {
	e := &errorWriter{w: w}
	w = e
	if _, err := io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "<gexf xmlns=\"http://www.gexf.net/1.3\" version=\"1.3\">\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "  <graph mode=\"static\" defaultedgetype=\"directed\">\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <attributes class=\"node\">\n"); err != nil {
		return err
	}
	for _, key := range []string{"kind", "packagePath", "packageName", "purl", "standard", "local", "external", "signature", "receiver"} {
		if err := writef(w, "      <attribute id=\"%s\" title=\"%s\" type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "    </attributes>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <attributes class=\"edge\">\n"); err != nil {
		return err
	}
	for _, key := range []string{"callType", "static", "location", "sourceName", "targetName", "sourcePurl", "sinkPurl", "purls"} {
		if err := writef(w, "      <attribute id=\"%s\" title=\"%s\" type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "    </attributes>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <nodes>\n"); err != nil {
		return err
	}
	if graph != nil {
		nodes := append([]model.CallGraphNode{}, graph.Nodes...)
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
		for _, node := range nodes {
			if err := writef(w, "      <node id=\"%s\" label=\"%s\">\n", xmlEscape(node.ID), xmlEscape(firstNonEmpty(node.Label, node.Name))); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "        <attvalues>\n"); err != nil {
				return err
			}
			gexfValue(w, "kind", node.Kind)
			gexfValue(w, "packagePath", node.PackagePath)
			gexfValue(w, "packageName", node.PackageName)
			gexfValue(w, "purl", node.PURL)
			gexfValue(w, "standard", fmt.Sprint(node.Standard))
			gexfValue(w, "local", fmt.Sprint(node.Local))
			gexfValue(w, "external", fmt.Sprint(node.External))
			gexfValue(w, "signature", node.Signature)
			gexfValue(w, "receiver", node.Receiver)
			if _, err := io.WriteString(w, "        </attvalues>\n"); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "      </node>\n"); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "    </nodes>\n"); err != nil {
			return err
		}
		if _, err := io.WriteString(w, "    <edges>\n"); err != nil {
			return err
		}
		edges := append([]model.CallGraphEdge{}, graph.Edges...)
		sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
		for _, edge := range edges {
			if err := writef(w, "      <edge id=\"%s\" source=\"%s\" target=\"%s\">\n", xmlEscape(edge.ID), xmlEscape(edge.SourceID), xmlEscape(edge.TargetID)); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "        <attvalues>\n"); err != nil {
				return err
			}
			gexfValue(w, "callType", edge.CallType)
			gexfValue(w, "static", fmt.Sprint(edge.Static))
			gexfValue(w, "location", formatLocation(edge.Position))
			gexfValue(w, "sourceName", edge.SourceName)
			gexfValue(w, "targetName", edge.TargetName)
			gexfValue(w, "sourcePurl", edge.SourcePURL)
			gexfValue(w, "sinkPurl", edge.SinkPURL)
			gexfValue(w, "purls", strings.Join(edge.PURLs, ","))
			if _, err := io.WriteString(w, "        </attvalues>\n"); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "      </edge>\n"); err != nil {
				return err
			}
		}
	}
	if _, err := io.WriteString(w, "    </edges>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "  </graph>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "</gexf>\n"); err != nil {
		return err
	}
	return e.first
}

// DataFlowGraphMLGraph renders the data-flow evidence as GraphML straight to
// w.
func DataFlowGraphMLGraph(w io.Writer, df *model.DataFlowEvidence) error {
	e := &errorWriter{w: w}
	w = e
	if _, err := io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n"); err != nil {
		return err
	}
	for _, key := range []string{"label", "kind", "symbol", "type", "packagePath", "purl", "function", "source", "sink", "category", "taintKinds", "fieldPath", "confidence", "location"} {
		if err := writef(w, "  <key id=\"%s\" for=\"node\" attr.name=\"%s\" attr.type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	for _, key := range []string{"kind", "label", "location"} {
		if err := writef(w, "  <key id=\"edge_%s\" for=\"edge\" attr.name=\"%s\" attr.type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "  <graph id=\"dataflows\" edgedefault=\"directed\">\n"); err != nil {
		return err
	}
	if df != nil {
		nodes := append([]model.DataFlowNode{}, df.Nodes...)
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
		for _, node := range nodes {
			if err := writef(w, "    <node id=\"%s\">\n", xmlEscape(node.ID)); err != nil {
				return err
			}
			graphMLData(w, "label", firstNonEmpty(node.Name, node.Symbol, node.ID))
			graphMLData(w, "kind", node.Kind)
			graphMLData(w, "symbol", node.Symbol)
			graphMLData(w, "type", node.Type)
			graphMLData(w, "packagePath", node.PackagePath)
			graphMLData(w, "purl", node.PURL)
			graphMLData(w, "function", node.Function)
			graphMLData(w, "source", fmt.Sprint(node.Source))
			graphMLData(w, "sink", fmt.Sprint(node.Sink))
			graphMLData(w, "category", node.Category)
			graphMLData(w, "taintKinds", strings.Join(node.TaintKinds, ","))
			graphMLData(w, "fieldPath", node.FieldPath)
			graphMLData(w, "confidence", node.Confidence)
			graphMLData(w, "location", formatLocation(node.Position))
			if _, err := io.WriteString(w, "    </node>\n"); err != nil {
				return err
			}
		}
		edges := append([]model.DataFlowEdge{}, df.Edges...)
		sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
		for _, edge := range edges {
			if err := writef(w, "    <edge id=\"%s\" source=\"%s\" target=\"%s\">\n", xmlEscape(edge.ID), xmlEscape(edge.SourceID), xmlEscape(edge.TargetID)); err != nil {
				return err
			}
			graphMLData(w, "edge_kind", edge.Kind)
			graphMLData(w, "edge_label", edge.Label)
			graphMLData(w, "edge_location", formatLocation(edge.Position))
			if _, err := io.WriteString(w, "    </edge>\n"); err != nil {
				return err
			}
		}
	}
	if _, err := io.WriteString(w, "  </graph>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "</graphml>\n"); err != nil {
		return err
	}
	return e.first
}

// DataFlowGEXFGraph renders the data-flow evidence as GEXF straight to w.
func DataFlowGEXFGraph(w io.Writer, df *model.DataFlowEvidence) error {
	e := &errorWriter{w: w}
	w = e
	if _, err := io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "<gexf xmlns=\"http://www.gexf.net/1.3\" version=\"1.3\">\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "  <graph mode=\"static\" defaultedgetype=\"directed\">\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <attributes class=\"node\">\n"); err != nil {
		return err
	}
	for _, key := range []string{"kind", "symbol", "type", "packagePath", "purl", "function", "source", "sink", "category", "taintKinds", "fieldPath", "confidence", "location"} {
		if err := writef(w, "      <attribute id=\"%s\" title=\"%s\" type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "    </attributes>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <attributes class=\"edge\">\n"); err != nil {
		return err
	}
	for _, key := range []string{"kind", "label", "location"} {
		if err := writef(w, "      <attribute id=\"%s\" title=\"%s\" type=\"string\" />\n", xmlEscape(key), xmlEscape(key)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "    </attributes>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <nodes>\n"); err != nil {
		return err
	}
	if df != nil {
		nodes := append([]model.DataFlowNode{}, df.Nodes...)
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
		for _, node := range nodes {
			if err := writef(w, "      <node id=\"%s\" label=\"%s\">\n", xmlEscape(node.ID), xmlEscape(firstNonEmpty(node.Name, node.Symbol, node.ID))); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "        <attvalues>\n"); err != nil {
				return err
			}
			gexfValue(w, "kind", node.Kind)
			gexfValue(w, "symbol", node.Symbol)
			gexfValue(w, "type", node.Type)
			gexfValue(w, "packagePath", node.PackagePath)
			gexfValue(w, "purl", node.PURL)
			gexfValue(w, "function", node.Function)
			gexfValue(w, "source", fmt.Sprint(node.Source))
			gexfValue(w, "sink", fmt.Sprint(node.Sink))
			gexfValue(w, "category", node.Category)
			gexfValue(w, "taintKinds", strings.Join(node.TaintKinds, ","))
			gexfValue(w, "fieldPath", node.FieldPath)
			gexfValue(w, "confidence", node.Confidence)
			gexfValue(w, "location", formatLocation(node.Position))
			if _, err := io.WriteString(w, "        </attvalues>\n"); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "      </node>\n"); err != nil {
				return err
			}
		}
	}
	if _, err := io.WriteString(w, "    </nodes>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "    <edges>\n"); err != nil {
		return err
	}
	if df != nil {
		edges := append([]model.DataFlowEdge{}, df.Edges...)
		sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
		for _, edge := range edges {
			if err := writef(w, "      <edge id=\"%s\" source=\"%s\" target=\"%s\">\n", xmlEscape(edge.ID), xmlEscape(edge.SourceID), xmlEscape(edge.TargetID)); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "        <attvalues>\n"); err != nil {
				return err
			}
			gexfValue(w, "kind", edge.Kind)
			gexfValue(w, "label", edge.Label)
			gexfValue(w, "location", formatLocation(edge.Position))
			if _, err := io.WriteString(w, "        </attvalues>\n"); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "      </edge>\n"); err != nil {
				return err
			}
		}
	}
	if _, err := io.WriteString(w, "    </edges>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "  </graph>\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "</gexf>\n"); err != nil {
		return err
	}
	return e.first
}

func writef(w io.Writer, format string, args ...any) error {
	_, err := fmt.Fprintf(w, format, args...)
	return err
}

func graphMLData(w io.Writer, key string, value string) {
	// Write failures are recorded by the errorWriter the renderer wraps w in.
	_ = writef(w, "      <data key=\"%s\">%s</data>\n", xmlEscape(key), xmlEscape(value))
}

func gexfValue(w io.Writer, key string, value string) {
	// Write failures are recorded by the errorWriter the renderer wraps w in.
	_ = writef(w, "          <attvalue for=\"%s\" value=\"%s\" />\n", xmlEscape(key), xmlEscape(value))
}

func xmlEscape(value string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}

func formatLocation(pos model.Position) string {
	if pos.Filename == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d:%d", pos.Filename, pos.Line, pos.Column)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
