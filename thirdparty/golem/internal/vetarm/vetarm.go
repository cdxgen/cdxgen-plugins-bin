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
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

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
	// Offline runs both arms under analyzer.OfflineEnv.
	Offline bool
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
	corpusRoot, err := resolveDir(options.CorpusRoot)
	if err != nil {
		return nil, fmt.Errorf("vetarm: resolving the corpus root: %w", err)
	}
	restore := pinProcessEnv()
	defer restore()
	names, err := selectCases(corpusRoot, options)
	if err != nil {
		return nil, err
	}
	vetGoVersion, err := goVersion(corpusRoot, options.Offline)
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
		dir, err := resolveDir(filepath.Join(corpusRoot, name))
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
			continue
		}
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

// resolveDir returns the absolute path of dir with symbolic links resolved.
// go reports positions from the working directory it was started in, and the
// harness hands it this spelling, so every path the two arms compare shares
// one root even when the corpus is reached through a link such as macOS's
// /tmp.
func resolveDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// pinnedEnvKeys are the variables both arms run with fixed values, and
// pinnedEnvValues their values. The proxy goes off so a fixture that would
// need a download fails loudly instead of reaching the network, and
// GOTOOLCHAIN follows the same rule. GOFLAGS, GOWORK and GOENV would let the
// invoking shell or a go.env file change what is loaded, so they are cleared.
var pinnedEnvValues = []string{"CGO_ENABLED=" + bench.CgoEnabled, "GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=", "GOWORK=off", "GOENV=off"}

// processEnvMutex serialises the changes pinProcessEnv makes to the process
// environment.
var processEnvMutex sync.Mutex

// pinProcessEnv applies the pinned variables to the process environment for
// the golem arm, whose package loader inherits it, and returns the function
// that puts the previous values back. Run holds the pin for its whole
// duration, so concurrent runs would see each other's pin, which is why the
// mutex makes a second Run wait.
func pinProcessEnv() func() {
	processEnvMutex.Lock()
	type previous struct {
		key   string
		value string
		set   bool
	}
	var saved []previous
	for _, pair := range pinnedEnvValues {
		key, value, _ := strings.Cut(pair, "=")
		old, set := os.LookupEnv(key)
		saved = append(saved, previous{key, old, set})
		os.Setenv(key, value)
	}
	return func() {
		for _, entry := range saved {
			if entry.set {
				os.Setenv(entry.key, entry.value)
			} else {
				os.Unsetenv(entry.key)
			}
		}
		processEnvMutex.Unlock()
	}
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
	index, importsCgo, err := indexCase(dir)
	if err != nil {
		return Case{Name: filepath.Base(dir)}, err
	}
	result := Case{Name: filepath.Base(dir), ImportsC: importsCgo}
	findings, err := golemArm(dir, index, options)
	if err != nil {
		return result, err
	}
	result.Golem = findings
	env := pinnedEnv(dir)
	if options.Offline {
		env = analyzer.OfflineEnv(dir, env)
	}
	result.Vet = vetArmWith(dir, index, importsCgo, env)
	matchFindings(&result, index)
	return result, nil
}

// golemArm runs golem's memory-safety inventory over one case and reduces the
// findings to the comparison's shape.
func golemArm(dir string, index caseIndex, options Options) ([]Finding, error) {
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
		Offline:      options.Offline,
	})
	if err != nil {
		return nil, fmt.Errorf("golem analyze: %w", err)
	}
	findings := make([]Finding, 0, len(report.MemorySafetyFindings))
	for _, finding := range report.MemorySafetyFindings {
		file := relToCase(finding.File, dir)
		function := bareFunction(finding.Function)
		if name, _, ok := index.at(file, finding.Line); ok {
			function = name
		}
		findings = append(findings, Finding{
			RuleID:   finding.RuleID,
			File:     file,
			Line:     finding.Line,
			Function: function,
			CWE:      finding.CWE,
		})
	}
	sort.SliceStable(findings, func(i, j int) bool { return golemBefore(findings[i], findings[j]) })
	return findings, nil
}

// bareFunction strips the package qualifier from a canonical function name.
// It names a golem finding only when the case's source has no declaration
// covering the line; otherwise the declaration's own name is used.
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
func vetArm(dir string, index caseIndex, importsCgo bool) VetRun {
	return vetArmWith(dir, index, importsCgo, pinnedEnv(dir))
}

// vetArmWith is vetArm under the given environment.
func vetArmWith(dir string, index caseIndex, importsCgo bool, env []string) VetRun {
	cmd := exec.Command("go", append(vetFlags(), "./...")...)
	cmd.Dir = dir
	cmd.Env = env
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
	if strings.TrimSpace(stdout.String()) == "" {
		if exitCode == 0 {
			// No output and a clean exit means the analyzers ran on packages
			// with nothing to report.
			return VetRun{Status: VetOK, Findings: []VetFinding{}}
		}
		if isNoPackages(stderr.String()) {
			return VetRun{Status: VetUnavailable, ExitCode: exitCode, Findings: []VetFinding{},
				Reason: noPackagesReason(stderr.String(), importsCgo)}
		}
		return VetRun{Status: VetErrored, ExitCode: exitCode, Findings: []VetFinding{},
			Reason: truncate(strings.TrimSpace(stderr.String()))}
	}
	findings, problems, parseErr := parseVetJSON(stdout.String(), dir, index)
	if parseErr != nil {
		reason := parseErr.Error()
		if note := strings.TrimSpace(stderr.String()); note != "" {
			reason += "; " + note
		}
		return VetRun{Status: VetErrored, ExitCode: exitCode, Findings: findings, Reason: truncate(reason)}
	}
	if len(problems) > 0 {
		return VetRun{Status: VetErrored, ExitCode: exitCode, Findings: findings, Reason: truncate(strings.Join(problems, "; "))}
	}
	run := VetRun{Status: VetOK, ExitCode: exitCode, Findings: findings}
	// go vet reports packages that failed to load or build on stderr while
	// still emitting diagnostics for the rest; the note keeps the document
	// honest about a partial run.
	if note := strings.TrimSpace(stderr.String()); note != "" {
		run.Reason = truncate(note)
	}
	return run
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
// environment with the pinned variables set, and PWD naming the directory the
// command runs in so that go's positions use the same spelling as the
// harness.
func pinnedEnv(dir string) []string {
	pinned := map[string]bool{"PWD": true}
	for _, pair := range pinnedEnvValues {
		key, _, _ := strings.Cut(pair, "=")
		pinned[key] = true
	}
	var out []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if pinned[key] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, pinnedEnvValues...)
	return append(out, "PWD="+dir)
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

// declarationKey identifies the function declaration a finding sits in: the
// case-relative file and the line the declaration starts on. Methods that
// share a name, several init functions and same-named functions in different
// packages all get different keys. A finding no parsed declaration covers has
// no key and never pairs.
func declarationKey(index caseIndex, file string, line int) (string, bool) {
	_, start, ok := index.at(file, line)
	if !ok {
		return "", false
	}
	return file + ":" + strconv.Itoa(start), true
}

// matchFindings pairs the arms' findings on the enclosing function
// declaration and sorts what remains into the golem-only and vet-only lists.
// Both lists sort by position so the document is stable across runs.
func matchFindings(result *Case, index caseIndex) {
	result.Agreed = []Agreement{}
	result.GolemOnly = []Finding{}
	remaining := map[string][]VetFinding{}
	var unpaired []VetFinding
	for _, finding := range result.Vet.Findings {
		key, ok := declarationKey(index, finding.File, finding.Line)
		if !ok {
			unpaired = append(unpaired, finding)
			continue
		}
		remaining[key] = append(remaining[key], finding)
	}
	for _, key := range sortedVetLists(remaining) {
		list := remaining[key]
		sort.SliceStable(list, func(i, j int) bool { return vetBefore(list[i], list[j]) })
		remaining[key] = list
	}
	for _, finding := range result.Golem {
		key, ok := declarationKey(index, finding.File, finding.Line)
		if !ok || len(remaining[key]) == 0 {
			result.GolemOnly = append(result.GolemOnly, finding)
			continue
		}
		vetFinding := remaining[key][0]
		remaining[key] = remaining[key][1:]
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
	result.VetOnly = append(result.VetOnly, unpaired...)
	sort.SliceStable(result.VetOnly, func(i, j int) bool { return vetBefore(result.VetOnly[i], result.VetOnly[j]) })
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
func goVersion(dir string, offline bool) (string, error) {
	cmd := exec.Command("go", "env", "GOVERSION")
	if offline {
		cmd.Env = analyzer.OfflineEnv(dir, nil)
	}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("vetarm: go env GOVERSION: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// vetDiagnostic is one diagnostic in `go vet -json` output.
type vetDiagnostic struct {
	Posn    string `json:"posn"`
	End     string `json:"end"`
	Message string `json:"message"`
}

// vetAnalyzerError is what `go vet -json` prints in place of an analyzer's
// diagnostics when the analyzer itself failed on a package.
type vetAnalyzerError struct {
	Error string `json:"error"`
}

// parseVetJSON decodes go vet's JSON output and resolves every diagnostic's
// function from the case's own source. go vet prints one JSON object per
// package, package path to analyzer name to the analyzer's diagnostics, so
// the output is a stream of objects. Positions arrive as absolute paths under
// -json. An analyzer that failed on a package is returned as a problem
// string, and findings decoded before a malformed object stay in the result
// next to the error.
func parseVetJSON(data string, dir string, index caseIndex) ([]VetFinding, []string, error) {
	if strings.TrimSpace(data) == "" {
		return nil, nil, errors.New("vetarm: empty vet output")
	}
	decoder := json.NewDecoder(strings.NewReader(data))
	findings := []VetFinding{}
	var problems []string
	finish := func() {
		sort.SliceStable(findings, func(i, j int) bool { return vetBefore(findings[i], findings[j]) })
		sort.Strings(problems)
	}
	for {
		var tree map[string]map[string]json.RawMessage
		err := decoder.Decode(&tree)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			finish()
			return findings, problems, fmt.Errorf("vetarm: decoding go vet output: %w", err)
		}
		for _, pkg := range sortedStringKeys(tree) {
			analyzers := tree[pkg]
			for _, analyzerName := range sortedStringKeys(analyzers) {
				var diagnostics []vetDiagnostic
				if err := json.Unmarshal(analyzers[analyzerName], &diagnostics); err != nil {
					var failure vetAnalyzerError
					if json.Unmarshal(analyzers[analyzerName], &failure) != nil || failure.Error == "" {
						finish()
						return findings, problems, fmt.Errorf("vetarm: decoding go vet output for %s %s: %w", pkg, analyzerName, err)
					}
					problems = append(problems, fmt.Sprintf("%s %s: %s", pkg, analyzerName, failure.Error))
					continue
				}
				for _, diagnostic := range diagnostics {
					file, line, column, ok := splitPosn(diagnostic.Posn)
					if !ok {
						finish()
						return findings, problems, fmt.Errorf("vetarm: go vet position %q does not parse", diagnostic.Posn)
					}
					relative := relToCase(file, dir)
					function, _, _ := index.at(relative, line)
					findings = append(findings, VetFinding{
						Analyzer: analyzerName,
						File:     relative,
						Line:     line,
						Column:   column,
						Function: function,
						Message:  diagnostic.Message,
					})
				}
			}
		}
	}
	finish()
	return findings, problems, nil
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

// externalPrefix marks a position outside the case directory; the document
// keeps the file's base name and never an absolute host path.
const externalPrefix = "<outside the case>/"

// relToCase shortens a position's path for the document: slash-separated and
// relative to the case directory when it is under it, with symbolic links
// resolved before giving up. A path outside the case keeps only its base
// name.
func relToCase(path, dir string) string {
	if !filepath.IsAbs(path) {
		return filepath.ToSlash(filepath.Clean(path))
	}
	candidates := []string{path}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		candidates = append(candidates, resolved)
	}
	for _, candidate := range candidates {
		rel, err := filepath.Rel(dir, candidate)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return externalPrefix + filepath.Base(path)
}

// caseIndex holds, per case-relative slash path, the function declarations of
// a parsed .go file.
type caseIndex map[string]fileIndex

// at names the function declaration that covers the line of the file and
// returns the line the declaration starts on. ok is false when the file is
// not indexed or the line is outside every declaration.
func (c caseIndex) at(file string, line int) (name string, start int, ok bool) {
	index, found := c[file]
	if !found {
		return "", 0, false
	}
	return index.at(line)
}

// walkGoFiles calls visit for every .go file a `go ... ./...` run over dir
// considers: directories whose names start with "." or "_", named testdata or
// vendor, and nested modules are skipped, as the go command skips them. visit
// receives the absolute path and the case-relative slash path.
func walkGoFiles(dir string, visit func(path, rel string)) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path == dir {
				return nil
			}
			name := entry.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return fs.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		visit(path, filepath.ToSlash(rel))
		return nil
	})
}

// indexCase parses every .go file the case's packages cover and returns the
// function index of them and whether any of them imports "C". Files that do
// not parse contribute no index entry rather than failing the case: a
// fixture the loader cannot type-check still deserves its vet column.
func indexCase(dir string) (caseIndex, bool, error) {
	fset := token.NewFileSet()
	index := caseIndex{}
	importsCgo := false
	err := walkGoFiles(dir, func(path, rel string) {
		// A file with syntax errors still yields its import list, which is
		// all the cgo question needs.
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if file == nil {
			return
		}
		for _, spec := range file.Imports {
			if value, unquoteErr := strconv.Unquote(spec.Path.Value); unquoteErr == nil && value == "C" {
				importsCgo = true
			}
		}
		if parseErr != nil {
			return
		}
		var spans []funcSpan
		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok || funcDecl.Body == nil {
				continue
			}
			spans = append(spans, funcSpan{
				name:      declarationName(funcDecl),
				startLine: fset.Position(funcDecl.Pos()).Line,
				endLine:   fset.Position(funcDecl.Body.End()).Line,
			})
		}
		if len(spans) > 0 {
			index[rel] = fileIndex{spans: spans}
		}
	})
	if err != nil {
		return nil, false, fmt.Errorf("vetarm: reading %s: %w", dir, err)
	}
	return index, importsCgo, nil
}

// declarationName spells a function declaration the way the document names
// it: Name for a function, Receiver.Name for a method, with the pointer and
// type parameters of the receiver dropped.
func declarationName(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	expr := decl.Recv.List[0].Type
	for {
		switch typed := expr.(type) {
		case *ast.StarExpr:
			expr = typed.X
		case *ast.ParenExpr:
			expr = typed.X
		case *ast.IndexExpr:
			expr = typed.X
		case *ast.IndexListExpr:
			expr = typed.X
		case *ast.Ident:
			return typed.Name + "." + decl.Name.Name
		default:
			return decl.Name.Name
		}
	}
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

// at names the function whose declaration covers the line and returns the
// line it starts on, or ok false when the line falls outside every function.
func (f fileIndex) at(line int) (name string, start int, ok bool) {
	for _, span := range f.spans {
		if span.startLine <= line && line <= span.endLine {
			return span.name, span.startLine, true
		}
	}
	return "", 0, false
}

func logf(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, format+"\n", args...)
}
