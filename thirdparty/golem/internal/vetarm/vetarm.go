// Package vetarm runs the vet arm of the memory-safety corpus comparison and
// records where golem's own rules and go vet's analyzers agree.
//
// For every corpus case the comparison runs two arms over the same directory:
// golem's memory-safety inventory, and `go vet -json -unsafeptr -cgocall` with
// the cgo mode internal/bench pins. Findings are matched on the enclosing
// function, which is what both arms can name without pretending they point at
// the same expression: golem reports the value it flagged, vet reports the
// conversion it questions, and the two are often a line apart. The document
// the comparison writes under testdata/arms/ lists per-case agreement,
// golem-only and vet-only findings, and keeps the cases where vet cannot run
// at all visible with the reason.
//
// vet's unsafeptr analyzer sees uintptr round trips; golem's rules add what
// vet cannot see, such as lengths and offsets from untrusted input, extents,
// allocation state and reflect results. The comparison exists to make both
// directions measurable rather than to grade one against the other.
package vetarm

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/analyzer"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/bench"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/corpus"
)

// vetAnalyzers are the analyzers the vet arm requests on every case. cgocall
// is requested even though the pinned cgo mode leaves the cgo cases with
// nothing to load: the attempt is part of the record.
var vetAnalyzers = []string{"unsafeptr", "cgocall"}

// The vet statuses of a case's vet arm. A case vet says nothing about is a
// recorded result, not a harness failure.
const (
	// VetOK means go vet ran; findings may still be empty.
	VetOK = "ok"
	// VetUnavailable means go vet had no package to vet. The cgo cases land
	// here under the pinned CGO_ENABLED=0, which excludes every file that
	// imports "C".
	VetUnavailable = "unavailable"
	// VetErrored means go vet failed without producing parseable output, for
	// example on a package that does not build.
	VetErrored = "error"
)

// Options configures one comparison run.
type Options struct {
	// CorpusRoot is the directory that holds the corpus case directories.
	CorpusRoot string
	// Only restricts the run to these case names; empty means every selected
	// case.
	Only []string
	// All widens the run to every corpus case. The default selects the cases
	// whose annotations expect memory-safety findings, which is the
	// hand-written arm this comparison exists for: elsewhere golem reports no
	// memory-safety findings and only the vet column would carry information.
	All bool
	// ToolVersion is recorded in the document as the golem version the golem
	// arm ran with.
	ToolVersion string
	// Log receives one progress line per case; nil is silent.
	Log io.Writer
}

// Document is the committed comparison record: one entry per corpus case,
// the agreement between the arms, and the run's overall counts.
type Document struct {
	GeneratedBy string `json:"generatedBy"`
	// GolemVersion is the golem tool version the golem arm ran with.
	GolemVersion string `json:"golemVersion"`
	// HarnessGoVersion is the toolchain the harness binary was built with.
	HarnessGoVersion string `json:"harnessGoVersion"`
	// VetGoVersion is the toolchain the vet arm invoked, from go env GOVERSION.
	VetGoVersion string `json:"vetGoVersion"`
	// CgoEnabled is the CGO_ENABLED both arms ran with.
	CgoEnabled string `json:"cgoEnabled"`
	// CgoNote explains the pin and its consequence for the cgo cases.
	CgoNote string `json:"cgoNote"`
	// Analyzers lists the analyzers requested from go vet.
	Analyzers []string `json:"analyzers"`
	// Scope says which corpus cases the run selected.
	Scope string `json:"scope"`
	Cases []Case `json:"cases"`
	// Summary holds the run's totals.
	Summary Summary `json:"summary"`
}

// Case is one corpus case's comparison.
type Case struct {
	Name string `json:"name"`
	// ImportsC records whether the case has a file that imports "C", which
	// decides what the vet arm can do under the pinned cgo mode.
	ImportsC bool `json:"importsC"`
	// Golem holds the golem arm's findings, sorted by file and line.
	Golem []Finding `json:"golem"`
	// Vet holds the vet arm's outcome.
	Vet VetRun `json:"vet"`
	// Agreed pairs a golem finding with the vet finding on the same function.
	Agreed []Agreement `json:"agreed"`
	// GolemOnly holds golem findings whose function has no vet counterpart.
	GolemOnly []Finding `json:"golemOnly"`
	// VetOnly holds vet findings whose function has no golem counterpart.
	VetOnly []VetFinding `json:"vetOnly"`
}

// Finding is one golem finding reduced to what a comparison can match on.
type Finding struct {
	RuleID string `json:"ruleId"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	// Function is the bare function name golem's canonical function ends in.
	Function string `json:"function"`
	CWE      int    `json:"cwe"`
}

// VetRun records what go vet did on one case.
type VetRun struct {
	// Status is one of the VetOK, VetUnavailable and VetErrored constants.
	Status string `json:"status"`
	// ExitCode is go vet's exit code. Under -json the code stays 0 whenever
	// the analyzers produced diagnostics, so the status never derives from it
	// alone.
	ExitCode int `json:"exitCode"`
	// Reason carries the tool output behind an unavailable or errored run,
	// and package errors go vet reported alongside findings.
	Reason string `json:"reason,omitempty"`
	// Findings holds the diagnostics, sorted by position.
	Findings []VetFinding `json:"findings"`
}

// VetFinding is one go vet diagnostic.
type VetFinding struct {
	Analyzer string `json:"analyzer"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	// Function is the function the position falls in, resolved from the
	// case's own source.
	Function string `json:"function"`
	Message  string `json:"message"`
}

// Agreement pairs the two arms' findings on one function.
type Agreement struct {
	File     string     `json:"file"`
	Function string     `json:"function"`
	Golem    Finding    `json:"golem"`
	Vet      VetFinding `json:"vet"`
}

// Summary holds the document's totals. Counts agree with the per-case lists:
// GolemFindings is len(Agreed)+len(GolemOnly) over all cases, and VetFindings
// is len(Agreed)+len(VetOnly).
type Summary struct {
	Cases         int `json:"cases"`
	GolemFindings int `json:"golemFindings"`
	VetFindings   int `json:"vetFindings"`
	Agreed        int `json:"agreed"`
	GolemOnly     int `json:"golemOnly"`
	VetOnly       int `json:"vetOnly"`
	// VetRan, VetUnavailable and VetErrored partition the cases by vet
	// status.
	VetRan         int `json:"vetRan"`
	VetUnavailable int `json:"vetUnavailable"`
	VetErrored     int `json:"vetErrored"`
}

// cgoNote records the decision both arms share. The pinned value is the one
// internal/bench pins, and its justification is bench's own: cgo on would run
// the host C compiler with flags the fixture chooses. The price is that the
// cgo cases have no vet column, because CGO_ENABLED=0 excludes their files
// before any analyzer can run.
const cgoNote = "Both arms run with CGO_ENABLED=0, the value internal/bench pins every bench and golden run to: cgo on would run the host C compiler with flags the fixture chooses. Under the pin the cases that import \"C\" load no packages, so go vet cannot run its cgocall analyzer on them and their vet column records unavailable. golem reads those files textually, so golem's findings for them stand alone in this document."

// Run selects corpus cases, executes both arms and returns the document.
// An error means the harness itself could not produce a comparison: a case
// golem failed to analyze, or the vet toolchain was unreachable. A case where
// vet has nothing to vet is a recorded result, not an error.
func Run(options Options) (*Document, error) {
	if options.CorpusRoot == "" {
		return nil, errors.New("vetarm: no corpus root")
	}
	if _, err := exec.LookPath("go"); err != nil {
		return nil, fmt.Errorf("vetarm: the vet arm needs the go command on PATH: %w", err)
	}
	// go vet's JSON positions are absolute, so the rest of the harness keys
	// its function index on absolute paths too and one root resolution feeds
	// both arms.
	corpusRoot, err := filepath.Abs(options.CorpusRoot)
	if err != nil {
		return nil, fmt.Errorf("vetarm: resolving the corpus root: %w", err)
	}
	names, err := selectCases(corpusRoot, options)
	if err != nil {
		return nil, err
	}
	vetGoVersion, err := goVersion()
	if err != nil {
		return nil, err
	}
	document := &Document{
		GeneratedBy:      "golem vet-compare",
		GolemVersion:     options.ToolVersion,
		HarnessGoVersion: runtime.Version(),
		VetGoVersion:     vetGoVersion,
		CgoEnabled:       bench.CgoEnabled,
		CgoNote:          cgoNote,
		Analyzers:        append([]string(nil), vetAnalyzers...),
		Scope:            scopeLabel(options.All),
	}
	var failures []string
	for _, name := range names {
		dir := filepath.Join(corpusRoot, name)
		result, err := runCase(dir, options)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		logf(options.Log, "vetarm: %-28s golem=%-2d vet=%-2d agreed=%d golemOnly=%d vetOnly=%d vet=%s",
			name, len(result.Golem), len(result.Vet.Findings), len(result.Agreed), len(result.GolemOnly), len(result.VetOnly), result.Vet.Status)
		document.Cases = append(document.Cases, result)
	}
	document.summarize()
	if len(failures) > 0 {
		return document, fmt.Errorf("%d case failure(s):\n  %s", len(failures), strings.Join(failures, "\n  "))
	}
	return document, nil
}

func scopeLabel(all bool) string {
	if all {
		return "every corpus case"
	}
	return "the corpus cases whose annotations expect memory-safety findings"
}

// selectCases lists the corpus case names the run compares, sorted. The
// default scope is the memory-safety arm: the cases whose annotations carry a
// finding expectation.
func selectCases(corpusRoot string, options Options) ([]string, error) {
	dirs, err := corpus.DiscoverCases(corpusRoot)
	if err != nil {
		return nil, fmt.Errorf("vetarm: discovering corpus cases: %w", err)
	}
	only := map[string]bool{}
	for _, name := range options.Only {
		only[name] = true
	}
	// The name filter is decided once, before the loop: deleting a matched
	// name from the map must not flip the run into the annotation-based
	// default scope for the directories that follow it.
	filterByNames := len(only) > 0
	var names []string
	for _, dir := range dirs {
		name := filepath.Base(dir)
		if filterByNames {
			if !only[name] {
				continue
			}
			delete(only, name)
		} else if !options.All {
			annotations, err := corpus.Parse(dir)
			if err != nil {
				return nil, fmt.Errorf("vetarm: %s: parsing annotations: %w", name, err)
			}
			if !corpus.HasKind(annotations, corpus.KindFinding) {
				continue
			}
		}
		names = append(names, name)
	}
	if len(only) > 0 {
		missing := make([]string, 0, len(only))
		for name := range only {
			missing = append(missing, name)
		}
		sort.Strings(missing)
		return nil, fmt.Errorf("vetarm: corpus cases not found under %s: %s", corpusRoot, strings.Join(missing, ", "))
	}
	sort.Strings(names)
	return names, nil
}

// runCase executes both arms on one case directory and matches the findings.
func runCase(dir string, options Options) (Case, error) {
	result := Case{Name: filepath.Base(dir), ImportsC: importsC(dir)}
	findings, err := golemArm(dir, options)
	if err != nil {
		return result, err
	}
	lookups, err := functionIndex(dir)
	if err != nil {
		return result, err
	}
	result.Golem = findings
	result.Vet = vetArm(dir, lookups)
	matchFindings(&result)
	return result, nil
}

// golemArm runs golem's memory-safety inventory over one case and reduces the
// findings to the comparison's shape.
func golemArm(dir string, options Options) ([]Finding, error) {
	env, err := corpus.ParseEnvSettings(dir)
	if err != nil {
		return nil, fmt.Errorf("parsing golem:env directives: %w", err)
	}
	report, err := analyzer.Analyze(analyzer.Options{
		Dir:          dir,
		IncludeLocal: true,
		Env:          env,
		CgoEnabled:   bench.CgoEnabled,
		MemorySafety: true,
		ToolVersion:  options.ToolVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("golem analyze: %w", err)
	}
	findings := make([]Finding, 0, len(report.MemorySafetyFindings))
	for _, finding := range report.MemorySafetyFindings {
		findings = append(findings, Finding{
			RuleID:   finding.RuleID,
			File:     filepath.Base(finding.File),
			Line:     finding.Line,
			Function: bareFunction(finding.Function),
			CWE:      finding.CWE,
		})
	}
	sort.SliceStable(findings, func(i, j int) bool { return golemBefore(findings[i], findings[j]) })
	return findings, nil
}

// bareFunction strips the package qualifier from a canonical function name,
// the only part both arms can agree on without guessing at receiver and
// package spelling.
func bareFunction(canonical string) string {
	if i := strings.LastIndex(canonical, "."); i >= 0 {
		return canonical[i+1:]
	}
	return canonical
}

func golemBefore(a, b Finding) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.RuleID < b.RuleID
}

// vetArm invokes go vet on a case directory and reduces its output.
func vetArm(dir string, lookups map[string]func(int) string) VetRun {
	cmd := exec.Command("go", append(vetFlags(), "./...")...)
	cmd.Dir = dir
	cmd.Env = pinnedEnv()
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	exitCode := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return VetRun{Status: VetErrored, Reason: truncate(err.Error()), Findings: []VetFinding{}}
		}
		exitCode = exitErr.ExitCode()
	}
	findings, parseErr := parseVetJSON(stdout.String(), dir, lookups)
	switch {
	case parseErr == nil:
		run := VetRun{Status: VetOK, ExitCode: exitCode, Findings: findings}
		// go vet reports packages that failed to load or build on stderr
		// while still emitting diagnostics for the rest; the note keeps the
		// document honest about a partial run.
		if note := strings.TrimSpace(stderr.String()); note != "" {
			run.Reason = truncate(note)
		}
		return run
	case exitCode == 0:
		// Diagnostic-free output that is not JSON means the analyzers ran on
		// packages with nothing to report.
		return VetRun{Status: VetOK, ExitCode: exitCode, Findings: []VetFinding{}}
	default:
		run := VetRun{Status: VetErrored, ExitCode: exitCode, Findings: []VetFinding{}}
		if isNoPackages(stderr.String()) {
			run.Status = VetUnavailable
			run.Reason = noPackagesReason(stderr.String(), importsC(dir))
			return run
		}
		run.Reason = truncate(strings.TrimSpace(stderr.String()))
		return run
	}
}

// vetFlags assembles the go vet invocation: JSON output, so every diagnostic
// names the analyzer that produced it, and the two analyzers the memory
// safety comparison is about.
func vetFlags() []string {
	flags := []string{"vet", "-json"}
	for _, name := range vetAnalyzers {
		flags = append(flags, "-"+name)
	}
	return flags
}

// pinnedEnv builds the environment every vet run gets: the process
// environment with the cgo mode, the module proxy and the toolchain pinned.
// The proxy goes off so a fixture that would need a download fails loudly
// instead of reaching the network, and GOTOOLCHAIN follows the same rule.
func pinnedEnv() []string {
	var out []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "CGO_ENABLED", "GOPROXY", "GOTOOLCHAIN":
			continue
		}
		out = append(out, entry)
	}
	return append(out, "CGO_ENABLED="+bench.CgoEnabled, "GOPROXY=off", "GOTOOLCHAIN=local")
}

// isNoPackages reports whether go vet's output says it had no package to vet,
// which is what a case whose every file the cgo pin excludes produces.
func isNoPackages(output string) bool {
	return strings.Contains(output, "matched no packages") || strings.Contains(output, "no packages to vet")
}

// noPackagesReason quotes the tool output and, for a case that imports "C",
// names the pin that excluded its files.
func noPackagesReason(output string, importsC bool) string {
	reason := truncate(strings.TrimSpace(output))
	if !importsC {
		return reason
	}
	return reason + ". The case's files import \"C\", and CGO_ENABLED=" + bench.CgoEnabled + " excludes them before any analyzer runs; the pin is the one internal/bench sets."
}

func truncate(text string) string {
	const limit = 400
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "..."
}

// matchFindings pairs the arms' findings on the enclosing function and sorts
// what remains into the golem-only and vet-only lists. Both lists sort by
// position so the document is stable across runs.
func matchFindings(result *Case) {
	result.Agreed = []Agreement{}
	result.GolemOnly = []Finding{}
	remaining := map[string][]VetFinding{}
	for _, finding := range result.Vet.Findings {
		remaining[finding.Function] = append(remaining[finding.Function], finding)
	}
	for _, key := range sortedVetLists(remaining) {
		list := remaining[key]
		sort.SliceStable(list, func(i, j int) bool { return vetBefore(list[i], list[j]) })
		remaining[key] = list
	}
	for _, finding := range result.Golem {
		counterparts := remaining[finding.Function]
		if len(counterparts) == 0 {
			result.GolemOnly = append(result.GolemOnly, finding)
			continue
		}
		vetFinding := counterparts[0]
		remaining[finding.Function] = counterparts[1:]
		result.Agreed = append(result.Agreed, Agreement{
			File:     finding.File,
			Function: finding.Function,
			Golem:    finding,
			Vet:      vetFinding,
		})
	}
	result.VetOnly = []VetFinding{}
	for _, key := range sortedVetLists(remaining) {
		result.VetOnly = append(result.VetOnly, remaining[key]...)
	}
}

func vetBefore(a, b VetFinding) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.Column < b.Column
}

func sortedVetLists(m map[string][]VetFinding) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// summarize fills the document's totals from the per-case lists.
func (d *Document) summarize() {
	for _, result := range d.Cases {
		d.Summary.Cases++
		d.Summary.Agreed += len(result.Agreed)
		d.Summary.GolemOnly += len(result.GolemOnly)
		d.Summary.VetOnly += len(result.VetOnly)
		switch result.Vet.Status {
		case VetOK:
			d.Summary.VetRan++
		case VetUnavailable:
			d.Summary.VetUnavailable++
		case VetErrored:
			d.Summary.VetErrored++
		}
	}
	d.Summary.GolemFindings = d.Summary.Agreed + d.Summary.GolemOnly
	d.Summary.VetFindings = d.Summary.Agreed + d.Summary.VetOnly
}

// goVersion names the toolchain the vet arm invokes.
func goVersion() (string, error) {
	out, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		return "", fmt.Errorf("vetarm: go env GOVERSION: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// vetJSON is the shape of `go vet -json`: package path to analyzer name to
// the analyzer's diagnostics.
type vetJSON map[string]map[string][]struct {
	Posn    string `json:"posn"`
	End     string `json:"end"`
	Message string `json:"message"`
}

// parseVetJSON decodes go vet's JSON output and resolves every diagnostic's
// function from the case's own source. Positions arrive as absolute paths
// under -json.
func parseVetJSON(data string, dir string, lookups map[string]func(int) string) ([]VetFinding, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return nil, errors.New("vetarm: empty vet output")
	}
	var parsed vetJSON
	if err := json.Unmarshal([]byte(data), &parsed); err != nil {
		return nil, fmt.Errorf("vetarm: decoding go vet output: %w", err)
	}
	findings := []VetFinding{}
	for _, pkg := range sortedStringKeys(parsed) {
		analyzers := parsed[pkg]
		for _, analyzerName := range sortedStringKeys(analyzers) {
			for _, diagnostic := range analyzers[analyzerName] {
				file, line, column, ok := splitPosn(diagnostic.Posn)
				if !ok {
					return nil, fmt.Errorf("vetarm: go vet position %q does not parse", diagnostic.Posn)
				}
				findings = append(findings, VetFinding{
					Analyzer: analyzerName,
					File:     relToCase(file, dir),
					Line:     line,
					Column:   column,
					Function: functionAt(lookups, lookupKey(dir, file), line),
					Message:  diagnostic.Message,
				})
			}
		}
	}
	sort.SliceStable(findings, func(i, j int) bool { return vetBefore(findings[i], findings[j]) })
	return findings, nil
}

func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// splitPosn splits a go vet position of the form path:line:column. Windows
// drive letters survive the split because the line and column are read from
// the end.
func splitPosn(posn string) (file string, line int, column int, ok bool) {
	parts := strings.Split(posn, ":")
	if len(parts) < 3 {
		return "", 0, 0, false
	}
	column, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return "", 0, 0, false
	}
	line, err = strconv.Atoi(parts[len(parts)-2])
	if err != nil {
		return "", 0, 0, false
	}
	return strings.Join(parts[:len(parts)-2], ":"), line, column, true
}

// relToCase shortens a vet position's path for the document: relative to the
// case directory when it is under it, unchanged otherwise.
func relToCase(path, dir string) string {
	if rel, err := filepath.Rel(dir, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return path
}

// lookupKey resolves the index key for a vet-reported file: the cleaned
// absolute path when the path is one, else the case-relative path joined.
func lookupKey(dir, file string) string {
	if !filepath.IsAbs(file) {
		file = filepath.Join(dir, file)
	}
	return filepath.Clean(file)
}

// functionAt names the function a line falls in, or "" when the case has no
// parsed index for the file.
func functionAt(lookups map[string]func(int) string, key string, line int) string {
	if lookup, ok := lookups[key]; ok {
		return lookup(line)
	}
	return ""
}

// functionIndex parses every .go file under dir and returns, per file, a
// function that names the enclosing function of a line. Files that do not
// parse contribute no entry rather than failing the case: a fixture the
// loader cannot type-check still deserves its vet column. Indexes are keyed
// by cleaned absolute path and by base name, so both an absolute vet position
// and a relative one resolve.
func functionIndex(dir string) (map[string]func(int) string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("vetarm: reading %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	lookups := map[string]func(int) string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil || file == nil {
			continue
		}
		var spans []funcSpan
		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok || funcDecl.Body == nil {
				continue
			}
			spans = append(spans, funcSpan{
				name:      funcDecl.Name.Name,
				startLine: fset.Position(funcDecl.Pos()).Line,
				endLine:   fset.Position(funcDecl.Body.End()).Line,
			})
		}
		if len(spans) == 0 {
			continue
		}
		index := fileIndex{spans: spans}
		key := filepath.Clean(path)
		lookups[key] = index.at
		lookups[entry.Name()] = index.at
	}
	return lookups, nil
}

// fileIndex is one parsed file's function table.
type fileIndex struct {
	// spans holds the file's function declarations in source order. Go has
	// no nested named functions, so the spans are disjoint and sorted.
	spans []funcSpan
}

type funcSpan struct {
	name      string
	startLine int
	endLine   int
}

// at names the function whose declaration covers the line, or "" when the
// line falls outside every function.
func (f fileIndex) at(line int) string {
	for _, span := range f.spans {
		if span.startLine <= line && line <= span.endLine {
			return span.name
		}
	}
	return ""
}

// importsC reports whether a case has a .go file that imports "C". The same
// question decides the analyzer tests' cgo mode; here it decides whether an
// unavailable vet column is explained by the pin.
func importsC(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err == nil && strings.Contains(string(data), `import "C"`) {
			return true
		}
	}
	return false
}

func logf(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, format+"\n", args...)
}
