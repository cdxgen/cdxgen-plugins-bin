package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/pprof"
	"strings"
	"time"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/analyzer"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/exporter"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// version is injected at build time (-X main.version=...); "dev" marks a
// binary built without the injection, so a shipped artifact can never pass a
// hardcoded release string off as its own.
var version = "dev"

// Exit codes follow the suite convention kosi documents: 0 success,
// 1 expectations failed, 2 usage error, 3 runtime error.
const (
	exitOK                 = 0
	exitExpectationsFailed = 1
	exitUsage              = 2
	exitRuntime            = 3
)

// usageError marks a mistake in how golem was invoked: an unparseable flag,
// an unknown mode, a required combination that is missing.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }

func usagef(format string, args ...any) error {
	return &usageError{err: fmt.Errorf(format, args...)}
}

// expectationsError marks a gate the input corpus failed: bench regressions,
// golden digest mismatches. The analysis itself ran; its OUTPUT is what
// failed.
type expectationsError struct{ err error }

func (e *expectationsError) Error() string { return e.err.Error() }
func (e *expectationsError) Unwrap() error { return e.err }

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// The usage text already went to stderr; that is help, not a
			// failure.
			os.Exit(exitOK)
		}
		_, _ = fmt.Fprintln(os.Stderr, err)
		switch {
		case isUsage(err):
			os.Exit(exitUsage)
		case isExpectations(err):
			os.Exit(exitExpectationsFailed)
		default:
			os.Exit(exitRuntime)
		}
	}
}

func isUsage(err error) bool {
	var ue *usageError
	return errors.As(err, &ue)
}

func isExpectations(err error) bool {
	var ee *expectationsError
	return errors.As(err, &ee)
}

func run(args []string, stdout io.Writer, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "help", "--help", "-h":
			printUsage(stdout)
			return nil
		case "version", "--version":
			_, _ = fmt.Fprintf(stdout, "golem %s\n", version)
			return nil
		case "bench":
			return runBench(args[1:], stdout, stderr)
		case "golden":
			return runGolden(args[1:], stdout, stderr)
		case "vet-compare":
			return runVetCompare(args[1:], stdout, stderr)
		case "analyze":
			args = args[1:]
		}
	}
	flags := flag.NewFlagSet("golem analyze", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", ".", "Go module/workspace directory to analyze")
	noRecurse := flags.Bool("no-recurse", false, "load --dir once, without looking for modules below it")
	patterns := flags.String("patterns", "./...", "comma-separated go/packages patterns")
	formatValue := flags.String("format", "json", "output format: json, graphml, gexf, or sarif")
	outFile := flags.String("out", "", "output file path; defaults to stdout")
	// --output is the suite alias for --out; whichever appears last wins.
	flags.StringVar(outFile, "output", "", "output file path (alias for --out); defaults to stdout")
	memorySafety := flags.Bool("memory-safety", false, "run the memory-safety inventory and report findings in the report's memorySafetyFindings section")
	sarifOut := flags.String("sarif-out", "", "write the memory-safety findings as SARIF 2.1.0 to this file; implies --memory-safety")
	pretty := flags.Bool("pretty", false, "indent JSON output; default is compact")
	callgraph := flags.String("callgraph", "none", "call graph mode: none, static, cha, rta, vta, or auto")
	callgraphTimeout := flags.Duration("callgraph-timeout", 0, "call-graph construction timeout; 0 disables")
	rootsFlag := flags.String("roots", "", "comma-separated root set specifiers: main, init, exported, tests, handlers, all, symbol:<regex>")
	reachableSymbols := flags.String("reachable-symbols", "", "file containing symbol names to compute reachability paths for")
	maxPathsPerSymbol := flags.Int("max-paths-per-symbol", 3, "maximum witness paths per reachable symbol")
	dataflow := flags.String("dataflow", "none", "data-flow mode: none, security, crypto, or all")
	dataflowPatterns := flags.String("dataflow-patterns", "", "optional JSON file with data-flow sources, sinks, passthroughs, and sanitizers")
	dataflowPacks := flags.String("dataflow-pattern-packs", "all", "comma-separated data-flow pattern packs: all, base, http, frameworks, data, filesystem, process, crypto, native, config, cloud")
	dataflowCallgraph := flags.String("dataflow-callgraph", "static", "call graph mode for data-flow dynamic summary replay: none, static, cha, rta, or vta")
	dataflowMax := flags.Int("dataflow-max-slices", 1000, "maximum data-flow slices to emit")
	dataflowWorkers := flags.Int("dataflow-workers", 0, "data-flow worker count; 0 uses GOMAXPROCS/all available cores")
	dataflowLargeRepoFunctions := flags.Int("dataflow-large-repo-functions", 1000, "function count at which large-repo data-flow materialization safeguards apply; 0 disables")
	dataflowMaxFunctionInstructions := flags.Int("dataflow-max-function-instructions", 200, "skip per-function slice materialization above this SSA instruction count in large repos; 0 disables")
	dataflowMaxTraceNodes := flags.Int("dataflow-max-trace-nodes", 64, "maximum ordered node IDs retained per data-flow trace")
	dataflowMaxTraceEdges := flags.Int("dataflow-max-trace-edges", 128, "maximum ordered edge IDs retained per data-flow trace")
	dataflowSkipGenerated := flags.Bool("dataflow-skip-generated", false, "skip generated files during per-function data-flow slice materialization")
	dataflowSkipTests := flags.Bool("dataflow-skip-tests", false, "skip test/example/benchmark files during per-function data-flow slice materialization")
	taintEngine := flags.String("taint-engine", "seam", "taint engine: seam (default; structured models, SCC-condensation summaries) or legacy (escape hatch)")
	dependencyDetail := flags.String("dependency-detail", "collapse", "call-graph dependency detail: drop, collapse, or full")
	includeAllFlows := flags.Bool("include-all-flows", false, "retain external-only flows/call stacks fully rooted in Go module cache paths (alias for --dependency-detail=full)")
	dataflowGraphFormat := flags.String("dataflow-graph-format", "graphml", "data-flow graph sidecar format: graphml or gexf")
	dataflowGraphOut := flags.String("dataflow-graph-out", "", "optional data-flow graph sidecar output path")
	maxProcs := flags.Int("max-procs", 0, "maximum Go scheduler threads; 0 uses all available CPU cores")
	memoryLimit := flags.String("memory-limit", "", "optional Go soft memory limit such as 4GiB, 800MiB, or 2GB")
	progress := flags.Bool("progress", false, "emit coarse progress logs to stderr during large analyses")
	cpuProfile := flags.String("cpuprofile", "", "write a CPU profile to this path; for diagnosing analysis slowness on large repositories")
	progressInterval := flags.Duration("progress-interval", 5*time.Second, "minimum interval between progress logs")
	tags := flags.String("tags", "", "comma-separated Go build tags")
	goexperiment := flags.String("goexperiment", "", "set GOEXPERIMENT for the load (e.g. simd); wins over the same variable in the process environment")
	mod := flags.String("mod", "", "module mode of the load, as for go build: vendor, readonly, or mod; mod cannot be used with --offline")
	overlay := flags.String("overlay", "", "go build overlay file ({\"Replace\": {...}}); relative paths inside it start at --dir")
	offline := flags.Bool("offline", false, offlineUsage)
	tests := flags.Bool("tests", false, "include test variants")
	includeStdlib := flags.Bool("include-stdlib", false, "include standard library usages and call graph nodes")
	includeLocal := flags.Bool("include-local", true, "include current module usages and call graph nodes")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err: err}
	}
	format, err := exporter.ParseFormat(*formatValue)
	if err != nil {
		return &usageError{err: err}
	}
	mode := strings.ToLower(strings.TrimSpace(*callgraph))
	if mode == "" {
		mode = "none"
	}
	if mode != "none" && mode != "static" && mode != "cha" && mode != "rta" && mode != "vta" && mode != "auto" {
		return usagef("unsupported callgraph mode %q: expected none, static, cha, rta, vta, or auto", *callgraph)
	}
	dfMode := strings.ToLower(strings.TrimSpace(*dataflow))
	if dfMode == "" {
		dfMode = "none"
	}
	if dfMode != "none" && dfMode != "security" && dfMode != "crypto" && dfMode != "all" {
		return usagef("unsupported dataflow mode %q: expected none, security, crypto, or all", *dataflow)
	}
	dfCallgraphMode := strings.ToLower(strings.TrimSpace(*dataflowCallgraph))
	if dfCallgraphMode == "" {
		dfCallgraphMode = "static"
	}
	if dfCallgraphMode != "none" && dfCallgraphMode != "static" && dfCallgraphMode != "cha" && dfCallgraphMode != "rta" && dfCallgraphMode != "vta" {
		return usagef("unsupported dataflow-callgraph mode %q: expected none, static, cha, rta, or vta", *dataflowCallgraph)
	}
	if format != exporter.FormatJSON && format != exporter.FormatSARIF && mode == "none" {
		return usagef("graphml and gexf exports require --callgraph static, cha, rta, or vta")
	}
	memoryLimitBytes, err := analyzer.ParseByteSize(*memoryLimit)
	if err != nil {
		return &usageError{err: err}
	}
	// Resolve dependency-detail with include-all-flows override.
	detail := *dependencyDetail
	if *includeAllFlows {
		detail = "full"
	}
	if detail != "drop" && detail != "collapse" && detail != "full" {
		return usagef("unsupported dependency-detail %q: expected drop, collapse, or full", detail)
	}
	te := strings.ToLower(strings.TrimSpace(*taintEngine))
	if te != "legacy" && te != "seam" {
		return usagef("unsupported taint-engine %q: expected legacy or seam", *taintEngine)
	}
	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			return fmt.Errorf("create cpu profile: %w", err)
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			return fmt.Errorf("start cpu profile: %w", err)
		}
		defer pprof.StopCPUProfile()
	}
	var envOverrides []string
	if v := strings.TrimSpace(*goexperiment); v != "" {
		envOverrides = append(envOverrides, "GOEXPERIMENT="+v)
	}
	report, err := analyzer.Analyze(analyzer.Options{Dir: *dir, Env: envOverrides, NoRecurse: *noRecurse, IncludeAllFlows: *includeAllFlows, Patterns: splitCSV(*patterns), BuildTags: splitCSV(*tags), ModFlag: strings.TrimSpace(*mod), Overlay: *overlay, Tests: *tests, Offline: *offline, IncludeStdlib: *includeStdlib, IncludeLocal: *includeLocal, CallGraphMode: mode, Roots: splitCSV(*rootsFlag), CallGraphTimeout: *callgraphTimeout, ReachableSymbols: *reachableSymbols, MaxPathsPerSymbol: *maxPathsPerSymbol, DataFlowMode: dfMode, DataFlowPacks: splitCSV(*dataflowPacks), DataFlowConfig: *dataflowPatterns, DataFlowMax: *dataflowMax, DataFlowCallGraphMode: dfCallgraphMode, DataFlowWorkers: *dataflowWorkers, DataFlowLargeRepoFunctions: *dataflowLargeRepoFunctions, DataFlowMaxFunctionInstructions: *dataflowMaxFunctionInstructions, DataFlowMaxTraceNodes: *dataflowMaxTraceNodes, DataFlowMaxTraceEdges: *dataflowMaxTraceEdges, DataFlowSkipGenerated: *dataflowSkipGenerated, DataFlowSkipTests: *dataflowSkipTests, DependencyDetail: detail, TaintEngine: te, MaxProcs: *maxProcs, MemoryLimit: memoryLimitBytes, Progress: *progress, ProgressInterval: *progressInterval, ProgressWriter: stderr, MemorySafety: *memorySafety || *sarifOut != "" || format == exporter.FormatSARIF, ToolVersion: version})
	var invalid *analyzer.InvalidOptionError
	if errors.As(err, &invalid) {
		return &usageError{err: err}
	}
	if err != nil {
		return err
	}
	if *sarifOut != "" {
		if err := writeSARIFOut(*sarifOut, report); err != nil {
			return err
		}
	}
	if *dataflowGraphOut != "" {
		if report.DataFlow == nil {
			return usagef("--dataflow-graph-out requires --dataflow security, crypto, or all")
		}
		graphFormat, err := exporter.ParseDataFlowGraphFormat(*dataflowGraphFormat)
		if err != nil {
			return err
		}
		if err := writeDataFlowGraphFile(*dataflowGraphOut, report.DataFlow, graphFormat); err != nil {
			return err
		}
	}
	writer := stdout
	var file *os.File
	if *outFile != "" {
		file, err = os.Create(*outFile)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		writer = file
	}
	if err := exporter.Write(writer, report, format, *pretty); err != nil {
		return err
	}
	// The report is written first: its diagnostics say what went wrong.
	if report.LoadFailure != "" {
		return fmt.Errorf("no package could be loaded: %s", report.LoadFailure)
	}
	return nil
}

// writeDataFlowGraphFile streams the graph export into the file: the document
// grows with the evidence, and materializing it as a []byte only duplicated
// the peak at the moment of writing.
func writeDataFlowGraphFile(path string, df *model.DataFlowEvidence, format exporter.DataFlowGraphFormat) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return exporter.DataFlowGraph(file, df, format)
}

// writeSARIFOut writes the findings SARIF document next to the report, the
// way --dataflow-graph-out writes the graph sidecar.
func writeSARIFOut(path string, report *model.Report) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return exporter.WriteMemorySafetySARIF(file, report, exporter.SARIFOptions{BaseURI: report.Options.Directory, ToolName: "golem", ToolVersion: report.Tool.Version}, false)
}

// offlineUsage describes --offline, which every command that loads packages
// takes.
const offlineUsage = "make no network request: report modules missing from the module cache instead of downloading them"

func splitCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  golem analyze [options]
  golem bench [options]
  golem golden [options]
  golem vet-compare [options]
  golem version

Commands:
  analyze   Run static analysis on a Go project
  bench     Measure the annotated corpus and pinned upstream fixtures
  golden    Generate or verify report digests for the golden fixtures
  vet-compare
            Compare golem's memory-safety findings with go vet's analyzers
            over the corpus and write testdata/arms/

Exit codes: 0 success; 1 expectations failed (bench/golden gates);
  2 usage error; 3 runtime error.

analyze exits 3, after writing the report with its diagnostics, when the load
failed and no package of any requested module loaded. It exits 0 for a module
with no Go files or with every file excluded by build tags or platform, for
packages that load with type errors, and when at least one of several modules
loads.

analyze Options:
  --dir <path>             Go module/workspace directory to analyze (default: .)
                           With the default pattern, the module at this
                           directory, the modules its go.work uses below it
                           and all other modules below it are analyzed
  --no-recurse             Load --dir once, without looking for other modules
  --patterns <patterns>    Comma-separated go/packages patterns (default: ./...)
  --format <format>        json, graphml, gexf, or sarif (default: json)
  --out <file>             Output file path (default: stdout)
  --output <file>          Alias for --out
  --pretty                 Indent JSON output (default: compact)
  --memory-safety          Run the memory-safety inventory; findings join the
                           report's memorySafetyFindings section
  --sarif-out <file>       Write the memory-safety findings as SARIF 2.1.0 to
                           this file; implies --memory-safety
  --callgraph <mode>       none, static, cha, rta, or vta (default: none)
  --dataflow <mode>        none, security, crypto, or all (default: none)
  --include-all-flows      Keep external-only flows/call stacks rooted in module cache paths
  --dataflow-patterns <f>  Custom data-flow pattern JSON
  --dataflow-pattern-packs Comma-separated packs: all, base, http, frameworks, data, filesystem, process, crypto, native, config, cloud
  --dataflow-callgraph     none, static, cha, rta, or vta for data-flow dynamic summary replay
  --dataflow-max-slices    Maximum source-to-sink slices to emit (default: 1000)
  --dataflow-workers       Data-flow worker count; 0 uses all available cores
  --dataflow-large-repo-functions Function count for large-repo safeguards; 0 disables
  --dataflow-max-function-instructions Skip materialization above this SSA instruction count in large repos; 0 disables
  --dataflow-max-trace-nodes Maximum ordered node IDs retained per trace
  --dataflow-max-trace-edges Maximum ordered edge IDs retained per trace
  --dataflow-skip-generated Skip generated files during slice materialization
  --dataflow-skip-tests     Skip test/example/benchmark files during slice materialization
  --dataflow-graph-format  graphml or gexf for data-flow sidecar (default: graphml)
  --dataflow-graph-out     Optional data-flow graph sidecar path
  --max-procs              Go scheduler CPU threads; 0 uses all available cores
  --memory-limit           Optional Go soft memory limit, e.g. 4GiB or 800MiB
  --progress               Emit coarse progress logs to stderr
  --progress-interval      Minimum interval between progress logs (default: 5s)
  --tags <tags>            Comma-separated Go build tags
  --offline                Make no network request: the go command runs with
                           GOPROXY=off, GOSUMDB=off and GOTOOLCHAIN=local,
                           and modules missing from the module cache are
                           reported instead of downloaded
  --goexperiment <value>   Set GOEXPERIMENT for the load, e.g. simd; wins over
                           the same variable already in the process environment
  --mod <mode>             Module mode of the load: vendor, readonly or mod.
                           mod may download modules and rewrite go.mod, and is
                           refused with --offline
  --overlay <file>         Overlay file of the build, as for go build -overlay.
                           Relative paths inside it start at --dir
  --tests                  Include test variants
  --include-stdlib         Include standard-library usages and call graph nodes
  --include-local          Include current-module usages and graph nodes (default: true)

bench Options:
  --manifest <file>        Fixture manifest (default: testdata/bench/manifest.json)
  --corpus <dir>           Corpus root (default: sibling of the manifest)
  --tier <tier>            quick (corpus only) or full (adds upstream repositories)
  --only <names>           Comma-separated fixture names
  --taint-engine <name>    Run every fixture under this engine: legacy or seam
  --baseline <file>        Compare against this baseline
  --update-baseline <file> Write measurements to this baseline
  --fail-on-regression     Exit non-zero on a blocking regression, unexpected
                           annotation failure, or report integrity violation
  --sarif <dir>            Write per-fixture SARIF findings
  --compare <file>         Results from the incumbent engine; prints a promotion verdict
  --fail-unless-promotable With --compare, exit non-zero unless every criterion is met
  --cache-dir <dir>        Upstream fixture cache (default: $XDG_CACHE_HOME/golem-bench)
  --offline                As for analyze; an upstream fixture that is not in
                           the fixture cache is skipped
  --out <file>             Results JSON path (default: stdout)

golden Options:
  --manifest, --corpus, --tier, --only, --cache-dir, --offline as above
  --dir <dir>              Golden digest directory (default: testdata/golden)
  --update                 Write digests instead of comparing them

vet-compare Options:
  --corpus <dir>           Corpus root (default: testdata/corpus)
  --out-dir <dir>          Directory for vet-comparison.json and
                           vet-comparison.md (default: testdata/arms)
  --all                    Compare every corpus case; the default selects the
                           cases whose annotations expect findings
  --only <names>           Comma-separated case names
  --offline                As for analyze`)
}
