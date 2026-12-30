package analyzer

import (
	"go/token"
	"io"
	"time"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/packages"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/native"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
)

type Options struct {
	Dir                             string
	NoRecurse                       bool
	IncludeAllFlows                 bool
	Patterns                        []string
	BuildTags                       []string
	Tests                           bool
	IncludeStdlib                   bool
	IncludeLocal                    bool
	CallGraphMode                   string
	Roots                           []string
	CallGraphTimeout                time.Duration
	ReachableSymbols                string
	MaxPathsPerSymbol               int
	DataFlowMode                    string
	DataFlowPacks                   []string
	DataFlowConfig                  string
	DataFlowMax                     int
	DataFlowCallGraphMode           string
	DataFlowWorkers                 int
	DataFlowLargeRepoFunctions      int
	DataFlowMaxFunctionInstructions int
	DataFlowMaxTraceNodes           int
	DataFlowMaxTraceEdges           int
	DataFlowSkipGenerated           bool
	DataFlowSkipTests               bool
	DependencyDetail                string
	TaintEngine                     string // "seam" (default) or "legacy" (escape hatch)
	// Env carries extra KEY=VALUE pairs applied to the load configuration's
	// environment, on top of the process environment and winning over it.
	// Keys are allowlisted by corpus.ValidateEnvPair to the build shape and
	// the module download settings (see corpus.AllowedEnvKeys), because
	// arbitrary keys such as GOFLAGS would turn an analysis option into
	// command execution in the toolchain. See THREAT_MODEL.md.
	Env []string
	// CgoEnabled, when non-empty, is the CGO_ENABLED every load runs with.
	// Empty leaves it to the process environment: unset means CGO_ENABLED=0
	// and an explicit value passes through (see effectiveLoadEnv). The CLI
	// leaves it empty so the analyst decides; a harness whose output must
	// not depend on the shell it runs in (the golden digests, the bench, the
	// parallel tests that cannot touch the process environment) sets it.
	CgoEnabled string
	// Offline runs every go command so that it makes no network request: a
	// module missing from the cache is reported, not downloaded. It wins over
	// Env and the process environment (see OfflineEnv).
	Offline bool
	// ModFlag is the -mod value of the load: vendor, readonly or mod.
	ModFlag string
	// Overlay names a `go build -overlay` file. Relative paths inside it start
	// at Dir.
	Overlay          string
	MaxProcs         int
	MemoryLimit      int64
	Progress         bool
	ProgressInterval time.Duration
	ProgressWriter   io.Writer
	IncludeSSA       bool
	IncludeSources   bool
	// MemorySafety runs the memory-safety inventory, which reports the
	// findings of the shared rusi/golem/kosi contract in the report's
	// memorySafetyFindings section.
	MemorySafety bool
	ToolVersion  string
	// goWork, when set, is the GOWORK value this load runs with, and
	// planDiagnostics are what module discovery has to say about it. Both are
	// set by module discovery only.
	goWork          string
	planDiagnostics []model.Diagnostic
	// overlay is the parsed Overlay and overlayName its name in the report.
	overlay     *overlay.Files
	overlayName string
	// applications is shared by the modules of one run; nil in a single load.
	applications *applicationPackages
}

type Analyzer struct {
	// values proves what the arguments of crypto calls hold; nil when no
	// package needs it.
	values *valueResolver
	// deadTLSWrites holds the positions of the tls.Config writes that are
	// overwritten before anything can read them.
	deadTLSWrites map[token.Pos]bool
	// registrations holds the position of the call that registered each
	// endpoint, to find its handler values on the SSA form.
	registrations map[string]token.Pos
	fset          *token.FileSet
	options       Options
	packageByPath map[string]*packages.Package
	moduleByPath  map[string]*model.Module
	rootModules   map[string]*model.Module
	native        *native.Analyzer
	// goroot is the GOROOT of the go command the packages were loaded with,
	// and standardByPath the standard-library classification of every loaded
	// package. See isStandardPackage.
	goroot string
	// gocache and modcache locate the build cache and module cache of the go
	// command the packages were loaded with, from the same `go env` probe that
	// answered the target. Evidence whose file lies outside the analysed
	// module and the module cache (typically cgo-generated files in the build
	// cache) is not reportable: it is derived output the analyst cannot open,
	// and its absolute path would leak the analyst's home directory into the
	// report. See reportableSource.
	gocache  string
	modcache string
	// cgoArtifacts carries the classified .syso records of this run, keyed by
	// path, so the artifact list can annotate the entries it would have
	// produced anyway instead of emitting each file twice.
	cgoArtifacts map[string]model.NativeArtifact
	// rawCallGraphs caches buildRawCallGraph results by requested mode. The
	// report call graph and the taint engines each ask for a graph from the
	// same program, and a static build is not cheap on a large one; the
	// contents depend only on (ctx, mode), so the second ask reuses the first.
	rawCallGraphs  map[string]rawCallGraphResult
	standardByPath map[string]bool
}

// rawCallGraphResult is the memoized outcome of one buildRawCallGraph call.
type rawCallGraphResult struct {
	graph       *callgraph.Graph
	algorithm   string
	diagnostics []model.Diagnostic
}
