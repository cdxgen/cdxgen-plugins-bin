package exporter

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/memsafe"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

type Format string
type DataFlowGraphFormat string

const (
	FormatJSON      Format              = "json"
	FormatGraphML   Format              = "graphml"
	FormatGEXF      Format              = "gexf"
	FormatSARIF     Format              = "sarif"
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
	case "sarif":
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported format %q: expected json, graphml, gexf, or sarif", value)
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
	case FormatSARIF:
		return WriteMemorySafetySARIF(w, report, SARIFOptions{BaseURI: report.Options.Directory, ToolName: "golem", ToolVersion: report.Tool.Version}, pretty)
	default:
		return fmt.Errorf("unsupported export format %q", format)
	}
}

// WriteMemorySafetySARIF renders the report's memory-safety findings as the
// SARIF 2.1.0 document the shared contract pins: fired rules only in
// tool.driver.rules, the flow as codeFlows, the fingerprint in
// partialFingerprints["memorySafetyFinding/v1"].
func WriteMemorySafetySARIF(w io.Writer, report *model.Report, options SARIFOptions, pretty bool) error {
	if report == nil {
		return fmt.Errorf("nil report")
	}
	registry, err := memsafe.BuiltinRegistry()
	if err != nil {
		return err
	}
	sourceRoot := "file:///"
	if options.BaseURI != "" {
		sourceRoot = strings.TrimSuffix(fileURI(filepath.Clean(options.BaseURI)), "/") + "/"
	}
	toolName := nonEmptyString(options.ToolName, "golem")
	document := memsafe.RenderSARIF(report.MemorySafetyFindings, registry, memsafe.SARIFOptions{
		ToolName:           toolName,
		ToolVersion:        nonEmptyString(options.ToolVersion, report.Tool.Version),
		ToolInformationURI: "https://github.com/cdxgen/cdxgen-plugins-bin",
		SourceRootURI:      sourceRoot,
	})
	b, err := encodeIndent(document, 0, pretty, true)
	if err != nil {
		return err
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	_, err = io.WriteString(w, "\n")
	return err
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

// writeReportJSON renders the report through the streaming walker with HTML
// escaping off, which is how the report has always been encoded. The arrays
// that grow with the analyzed code (the report's top-level evidence lists,
// the call graph nodes and edges, the data-flow nodes, edges and slices) are
// written one element at a time.
func writeReportJSON(w io.Writer, report *model.Report, pretty bool) error {
	if report == nil {
		return fmt.Errorf("nil report")
	}
	return writeJSONStream(w, report, pretty, false)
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
