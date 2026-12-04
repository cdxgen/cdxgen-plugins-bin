package vetarm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// jsonPath spells a file path as the inside of a JSON string, escaping the
// backslashes of a Windows path.
func jsonPath(path string) string {
	quoted, err := json.Marshal(path)
	if err != nil {
		panic(err)
	}
	return string(quoted[1 : len(quoted)-1])
}

// corpusRoot is the annotated corpus the comparison runs over, one directory
// per self-contained case.
const corpusRoot = "../../testdata/corpus"

// runOnce executes the comparison once per test binary and shares the result,
// because every arm of it costs a golem analysis and a go vet process.
var runOnce = sync.OnceValues(func() (*Document, error) {
	return Run(Options{CorpusRoot: corpusRoot, ToolVersion: "test"})
})

func skipIfShort(t *testing.T, cost string) {
	t.Helper()
	if testing.Short() {
		t.Skipf("skipping in -short mode: %s", cost)
	}
}

func vetArmCase(t *testing.T, document *Document, name string) Case {
	t.Helper()
	for _, result := range document.Cases {
		if result.Name == name {
			return result
		}
	}
	t.Fatalf("the comparison has no case %s", name)
	return Case{}
}

// TestVetArmMemorySafetyCases runs both arms over the memory-safety corpus
// and checks the comparison's shape: the eleven mem-* cases, a golem finding
// behind each, an unavailable vet column exactly where the cgo pin removes
// the files, and totals that agree with the per-case lists.
func TestVetArmMemorySafetyCases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mem-mmap-unmap and mem-ptr-roundtrip call unix syscalls (syscall.Mmap, a five-argument syscall.Syscall) and do not build on Windows")
	}
	skipIfShort(t, "runs golem and go vet over the memory-safety corpus")
	document, err := runOnce()
	if err != nil {
		t.Fatalf("vet comparison failed: %v", err)
	}
	if len(document.Cases) != 11 {
		t.Fatalf("the comparison covered %d cases, want the 11 mem-* cases", len(document.Cases))
	}
	for _, result := range document.Cases {
		if !strings.HasPrefix(result.Name, "mem-") {
			t.Errorf("case %s is outside the memory-safety arm", result.Name)
		}
		if len(result.Golem) == 0 {
			t.Errorf("%s: the golem arm produced no findings", result.Name)
		}
		for _, finding := range result.Golem {
			if !strings.HasPrefix(finding.RuleID, "GOLEM-MS-") {
				t.Errorf("%s: golem finding %q is not a memory-safety rule", result.Name, finding.RuleID)
			}
			if finding.Function == "" {
				t.Errorf("%s: golem finding %s has no function name", result.Name, finding.RuleID)
			}
		}
		switch {
		case result.ImportsC:
			if result.Vet.Status != VetUnavailable {
				t.Errorf("%s: vet status = %q, want unavailable under the cgo pin", result.Name, result.Vet.Status)
			}
			if result.Vet.Reason == "" {
				t.Errorf("%s: an unavailable vet column must record the reason", result.Name)
			}
			if !strings.Contains(result.Vet.Reason, "CGO_ENABLED") {
				t.Errorf("%s: the unavailable reason must name the pin; got %q", result.Name, result.Vet.Reason)
			}
		case result.Vet.Status != VetOK:
			t.Errorf("%s: vet status = %q with reason %q, want a completed run", result.Name, result.Vet.Status, result.Vet.Reason)
		}
	}

	// The pointer-roundtrip case is the one unsafeptr exists for: the
	// uintptr that sat in a variable and converted back. The vet column
	// carries the diagnostic, and both arms agree on the function.
	roundtrip := vetArmCase(t, document, "mem-ptr-roundtrip")
	if len(roundtrip.Vet.Findings) != 1 {
		t.Fatalf("mem-ptr-roundtrip: vet column holds %d findings, want the one unsafeptr diagnostic", len(roundtrip.Vet.Findings))
	}
	vetFinding := roundtrip.Vet.Findings[0]
	if vetFinding.Analyzer != "unsafeptr" || vetFinding.Function != "load" || vetFinding.File != "main.go" || vetFinding.Line != 19 {
		t.Errorf("mem-ptr-roundtrip: vet finding = %+v, want unsafeptr on load at main.go:19", vetFinding)
	}
	if len(roundtrip.Agreed) != 1 || roundtrip.Agreed[0].Golem.RuleID != "GOLEM-MS-PTR-001" || len(roundtrip.GolemOnly) != 0 {
		t.Errorf("mem-ptr-roundtrip: agreed = %+v, golemOnly = %+v, want one agreement on GOLEM-MS-PTR-001", roundtrip.Agreed, roundtrip.GolemOnly)
	}

	// The pointer-offset case appears in the vet column as a completed run
	// with nothing in it: unsafeptr only sees uintptr round trips, and an
	// unsafe.Add whose offset no guard bounds by the extent passes without a
	// uintptr conversion. golem's PTR-002 findings stand alone.
	offset := vetArmCase(t, document, "mem-ptr-offset")
	if offset.Vet.Status != VetOK || len(offset.Vet.Findings) != 0 {
		t.Errorf("mem-ptr-offset: vet column = %+v, want a completed run with no findings", offset.Vet)
	}
	var offsetRules []string
	for _, finding := range offset.GolemOnly {
		offsetRules = append(offsetRules, finding.Function+":"+finding.RuleID)
	}
	if want := []string{"unbounded:GOLEM-MS-PTR-002", "constantGuard:GOLEM-MS-PTR-002"}; !reflect.DeepEqual(offsetRules, want) {
		t.Errorf("mem-ptr-offset: golem-only = %v, want %v", offsetRules, want)
	}

	// The reflect cases show both directions on one case: vet sees the
	// conversion of the header's Data field and of the UnsafeAddr round trip,
	// while the header built by declaration and the unsafe.Add arithmetic are
	// golem-only.
	header := vetArmCase(t, document, "mem-reflect-header")
	if len(header.Agreed) != 1 || header.Agreed[0].Function != "builtHeader" || len(header.GolemOnly) != 1 || header.GolemOnly[0].Function != "declaredHeader" {
		t.Errorf("mem-reflect-header: agreed = %+v, golemOnly = %+v, want builtHeader agreed and declaredHeader golem-only", header.Agreed, header.GolemOnly)
	}
	pointer := vetArmCase(t, document, "mem-reflect-pointer")
	if len(pointer.Agreed) != 1 || pointer.Agreed[0].Function != "slice" || len(pointer.GolemOnly) != 1 || pointer.GolemOnly[0].Function != "arithmetic" {
		t.Errorf("mem-reflect-pointer: agreed = %+v, golemOnly = %+v, want slice agreed and arithmetic golem-only", pointer.Agreed, pointer.GolemOnly)
	}

	// Totals must be the sums of the per-case lists, and the vet statuses
	// must partition the cases.
	summary := document.Summary
	if summary.Cases != len(document.Cases) {
		t.Errorf("summary cases = %d, want %d", summary.Cases, len(document.Cases))
	}
	golemFindings, vetFindings, agreed := 0, 0, 0
	statuses := map[string]int{}
	for _, result := range document.Cases {
		golemFindings += len(result.Agreed) + len(result.GolemOnly)
		vetFindings += len(result.Agreed) + len(result.VetOnly)
		agreed += len(result.Agreed)
		statuses[result.Vet.Status]++
	}
	if summary.GolemFindings != golemFindings || summary.VetFindings != vetFindings || summary.Agreed != agreed {
		t.Errorf("summary = %+v, want golem=%d vet=%d agreed=%d", summary, golemFindings, vetFindings, agreed)
	}
	if statuses[VetOK] != summary.VetRan || statuses[VetUnavailable] != summary.VetUnavailable || statuses[VetErrored] != summary.VetErrored {
		t.Errorf("vet statuses %v disagree with the summary's partition %d/%d/%d", statuses, summary.VetRan, summary.VetUnavailable, summary.VetErrored)
	}
	if summary.VetUnavailable != 4 {
		t.Errorf("vet unavailable = %d cases, want the 4 that import \"C\"", summary.VetUnavailable)
	}

	// The document survives a JSON round trip unchanged, which is what a
	// consumer of the committed file reads.
	raw, err := document.JSONBytes()
	if err != nil {
		t.Fatalf("rendering the document: %v", err)
	}
	var decoded Document
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("the rendered JSON does not parse: %v", err)
	}
	if !reflect.DeepEqual(*document, decoded) {
		t.Error("the document changed across a JSON round trip")
	}
}

// TestVetArmMarkdownSummary checks that the human-readable page names every
// case, states the cgo decision, and carries the agreement the JSON records.
func TestVetArmMarkdownSummary(t *testing.T) {
	skipIfShort(t, "shares the comparison the cases test ran")
	document, err := runOnce()
	if err != nil {
		t.Fatalf("vet comparison failed: %v", err)
	}
	markdown := string(document.Markdown())
	for _, result := range document.Cases {
		if !strings.Contains(markdown, "| "+result.Name+" |") {
			t.Errorf("the markdown has no table row for %s", result.Name)
		}
	}
	if !strings.Contains(markdown, "## The cgo pin") {
		t.Error("the markdown does not state the cgo decision")
	}
	if !strings.Contains(markdown, "unsafeptr") {
		t.Error("the markdown does not name the analyzer both arms agreed on")
	}
	if strings.Count(markdown, "unavailable") < document.Summary.VetUnavailable {
		t.Errorf("the markdown mentions unavailable fewer times (%d) than cases carry the status (%d)", strings.Count(markdown, "unavailable"), document.Summary.VetUnavailable)
	}
}

// TestCommittedArmsDocumentMatchesRun keeps the committed record in step with
// what the harness computes. The run's whole document is rendered and
// compared byte for byte with the committed JSON and markdown; only the three
// tool versions are taken from the committed file first, because they name the
// toolchain that produced the record and not what the record says.
func TestCommittedArmsDocumentMatchesRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the committed record is a unix record: mem-mmap-unmap uses syscall.Mmap, which does not build on Windows, so the vet arm records an error there")
	}
	skipIfShort(t, "shares the comparison the cases test ran")
	document, err := runOnce()
	if err != nil {
		t.Fatalf("vet comparison failed: %v", err)
	}
	arms := filepath.Join("..", "..", "testdata", "arms")
	committedJSON, err := os.ReadFile(filepath.Join(arms, JSONName))
	if err != nil {
		t.Fatalf("reading the committed comparison: %v", err)
	}
	committedMarkdown, err := os.ReadFile(filepath.Join(arms, MarkdownName))
	if err != nil {
		t.Fatalf("reading the committed markdown: %v", err)
	}
	var committed Document
	if err := json.Unmarshal(committedJSON, &committed); err != nil {
		t.Fatalf("the committed %s does not parse: %v", JSONName, err)
	}
	masked := *document
	masked.GolemVersion = committed.GolemVersion
	masked.HarnessGoVersion = committed.HarnessGoVersion
	masked.VetGoVersion = committed.VetGoVersion
	rendered, err := masked.JSONBytes()
	if err != nil {
		t.Fatalf("rendering the run: %v", err)
	}
	if string(rendered) != string(committedJSON) {
		t.Errorf("the committed %s differs from a fresh run (tool versions masked); regenerate it with golem vet-compare%s", JSONName, firstDifference(string(committedJSON), string(rendered)))
	}
	if got := string(masked.Markdown()); got != string(committedMarkdown) {
		t.Errorf("the committed %s differs from the markdown of a fresh run; regenerate it with golem vet-compare%s", MarkdownName, firstDifference(string(committedMarkdown), got))
	}
}

// firstDifference names the first line two texts disagree on.
func firstDifference(committed, fresh string) string {
	want, got := strings.Split(committed, "\n"), strings.Split(fresh, "\n")
	for i := 0; i < len(want) || i < len(got); i++ {
		var a, b string
		if i < len(want) {
			a = want[i]
		}
		if i < len(got) {
			b = got[i]
		}
		if a != b {
			return fmt.Sprintf("\nline %d:\n  committed: %s\n  fresh:     %s", i+1, a, b)
		}
	}
	return ""
}

// TestSelectCasesRejectsUnknownOnlyNames guards against a typo in --only
// silently comparing nothing, or an unknown name silently comparing
// everything.
func TestSelectCasesRejectsUnknownOnlyNames(t *testing.T) {
	_, err := selectCases(corpusRoot, Options{CorpusRoot: corpusRoot, Only: []string{"mem-ptr-roundtrip", "no-such-case"}})
	if err == nil || !strings.Contains(err.Error(), "no-such-case") {
		t.Fatalf("err = %v, want the unknown case named", err)
	}
	names, err := selectCases(corpusRoot, Options{CorpusRoot: corpusRoot, Only: []string{"mem-ptr-roundtrip"}})
	if err != nil {
		t.Fatalf("selectCases with a known name failed: %v", err)
	}
	if len(names) != 1 || names[0] != "mem-ptr-roundtrip" {
		t.Errorf("names = %v, want only mem-ptr-roundtrip", names)
	}
}

// TestParseVetJSON covers the vet output decoder: analyzer attribution,
// position splitting, function resolution, sorting, and the errors a
// non-JSON output produces.
func TestParseVetJSON(t *testing.T) {
	dir := t.TempDir()
	source := "package example\n\nfunc flagged() {\n\tx := 1\n\t_ = x\n}\n\nfunc unflagged() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	output := `{
	"example.com/case": {
		"unsafeptr": [
			{"posn": "` + jsonPath(filepath.Join(dir, "main.go")) + `:3:8", "end": "` + jsonPath(filepath.Join(dir, "main.go")) + `:3:20", "message": "possible misuse of unsafe.Pointer"}
		],
		"cgocall": [
			{"posn": "` + jsonPath(filepath.Join(dir, "main.go")) + `:3:2", "end": "", "message": "passing Go pointer to C"}
		]
	}
}`
	index, _, err := indexCase(dir)
	if err != nil {
		t.Fatalf("function index: %v", err)
	}
	findings, problems, err := parseVetJSON(output, dir, index)
	if err != nil || len(problems) != 0 {
		t.Fatalf("parseVetJSON: %v, problems %v", err, problems)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	if findings[0].Analyzer != "cgocall" || findings[0].Line != 3 || findings[0].Column != 2 || findings[0].Function != "flagged" {
		t.Errorf("first finding = %+v, want cgocall at 3:2 in flagged", findings[0])
	}
	if findings[1].Analyzer != "unsafeptr" || findings[1].Column != 8 || findings[1].Function != "flagged" {
		t.Errorf("second finding = %+v, want unsafeptr at 3:8 in flagged", findings[1])
	}
	if findings[0].File != "main.go" {
		t.Errorf("file = %q, want the case-relative main.go", findings[0].File)
	}

	if _, _, err := parseVetJSON("not json", dir, index); err == nil {
		t.Error("garbage output parsed without an error")
	}
	if _, _, err := parseVetJSON("", dir, index); err == nil {
		t.Error("empty output parsed without an error")
	}
	broken := `{"pkg": {"unsafeptr": [{"posn": "no-position-here", "message": "m"}]}}`
	if _, _, err := parseVetJSON(broken, dir, index); err == nil {
		t.Error("a diagnostic without a parsable position parsed without an error")
	}
}

// TestParseVetJSONReadsEveryPackage is the reproducer for a multi-package
// run: go vet prints one JSON object per package, and every one of them
// counts, including an object that follows a diagnostic-free one.
func TestParseVetJSONReadsEveryPackage(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	source := "package p\n\nfunc f() {\n}\n"
	for _, rel := range []string{"main.go", "sub/sub.go"} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	output := `{"example.com/p": {"unsafeptr": [{"posn": "` + jsonPath(filepath.Join(dir, "main.go")) + `:4:1", "message": "one"}]}}
{"example.com/p/sub": {"unsafeptr": [{"posn": "` + jsonPath(filepath.Join(dir, "sub", "sub.go")) + `:4:1", "message": "two"}]}}
`
	index, _, err := indexCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	findings, problems, err := parseVetJSON(output, dir, index)
	if err != nil || len(problems) != 0 {
		t.Fatalf("parseVetJSON: %v, problems %v", err, problems)
	}
	if len(findings) != 2 || findings[0].File != "main.go" || findings[1].File != "sub/sub.go" || findings[1].Function != "f" {
		t.Errorf("findings = %+v, want one in main.go and one in sub/sub.go", findings)
	}

	// A malformed second object keeps the first one's findings and reports
	// the error rather than hiding it.
	findings, _, err = parseVetJSON(strings.SplitN(output, "\n", 2)[0]+"\n{oops", dir, index)
	if err == nil || len(findings) != 1 {
		t.Errorf("findings = %+v, err = %v, want the first package's finding and an error", findings, err)
	}
}

// TestParseVetJSONReportsAnalyzerErrors covers go vet's {"error": ...} value,
// which stands where an analyzer's diagnostics would.
func TestParseVetJSONReportsAnalyzerErrors(t *testing.T) {
	findings, problems, err := parseVetJSON(`{"example.com/p": {"unsafeptr": {"error": "boom"}}}`, t.TempDir(), caseIndex{})
	if err != nil {
		t.Fatalf("parseVetJSON: %v", err)
	}
	if len(findings) != 0 || len(problems) != 1 || !strings.Contains(problems[0], "unsafeptr") || !strings.Contains(problems[0], "boom") {
		t.Errorf("findings = %v, problems = %v, want one problem naming the analyzer and the message", findings, problems)
	}
}

// TestFunctionIndexCoversSpans checks the line-to-function table: a line
// inside a function resolves, a line between functions does not, and a
// missing file answers empty rather than failing.
func TestFunctionIndexCoversSpans(t *testing.T) {
	dir := t.TempDir()
	source := "package example\n\nfunc first() {\n\tline(3)\n}\n\nfunc second() {\n\tline(7)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	index, _, err := indexCase(dir)
	if err != nil {
		t.Fatalf("function index: %v", err)
	}
	// The source above puts first() on lines 3 to 5, the gap on line 6, and
	// second() on lines 7 to 9; line 10 is past the last function.
	for _, tc := range []struct {
		line int
		want string
	}{{3, "first"}, {4, "first"}, {5, "first"}, {6, ""}, {7, "second"}, {8, "second"}, {9, "second"}, {10, ""}} {
		if got, _, _ := index.at("main.go", tc.line); got != tc.want {
			t.Errorf("line %d resolved to %q, want %q", tc.line, got, tc.want)
		}
	}
	if _, _, ok := index.at("absent.go", 3); ok {
		t.Error("a file outside the index resolved")
	}
}

// TestIndexCaseWalksPackagesLikeGo checks that the index covers subpackages
// and skips what ./... skips: testdata, underscore and dot directories, and
// nested modules. It also checks method naming and the cgo question.
func TestIndexCaseWalksPackagesLikeGo(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"main.go":          "package p\n\ntype T struct{}\ntype G[X any] struct{}\n\nfunc (T) a() {}\nfunc (*T) b() {}\nfunc (g *G[X]) c() {}\nfunc init() {}\nfunc init() {}\n",
		"sub/deep/x.go":    "package deep\n\nfunc d() {}\n",
		"testdata/skip.go": "package skip\n\nfunc s() {}\n",
		"_hidden/skip.go":  "package skip\n\nfunc s() {}\n",
		"nested/go.mod":    "module example.com/nested\n",
		"nested/skip.go":   "package nested\n\nfunc s() {}\n",
		"comment.go":       "package p\n\n// import \"C\"\nfunc commented() {}\n",
		"grouped.go":       "package p\n\nimport (\n\t\"C\"\n\t\"unsafe\"\n)\n\nvar _ unsafe.Pointer\n",
	}
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	index, importsCgo, err := indexCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !importsCgo {
		t.Error("a grouped import of \"C\" was not found")
	}
	for _, rel := range []string{"testdata/skip.go", "_hidden/skip.go", "nested/skip.go"} {
		if _, ok := index[rel]; ok {
			t.Errorf("%s is indexed but ./... skips it", rel)
		}
	}
	if name, _, ok := index.at("sub/deep/x.go", 3); !ok || name != "d" {
		t.Errorf("sub/deep/x.go line 3 = %q, %v, want d", name, ok)
	}
	var names []string
	for line := 6; line <= 10; line++ {
		name, _, _ := index.at("main.go", line)
		names = append(names, name)
	}
	if want := []string{"T.a", "T.b", "G.c", "init", "init"}; !reflect.DeepEqual(names, want) {
		t.Errorf("declaration names = %v, want %v", names, want)
	}

	// A "C" in a comment is not an import.
	if err := os.Remove(filepath.Join(dir, "grouped.go")); err != nil {
		t.Fatal(err)
	}
	if _, importsCgo, _ = indexCase(dir); importsCgo {
		t.Error("an import \"C\" inside a comment counted as a cgo import")
	}
}

// TestSplitPosn covers the position splitter, including a Windows-style path
// whose drive letter contains a colon.
func TestSplitPosn(t *testing.T) {
	for _, tc := range []struct {
		posn     string
		wantFile string
		wantLine int
		wantCol  int
		want     bool
	}{{"/tmp/case/main.go:19:15", "/tmp/case/main.go", 19, 15, true},
		{"C:\\case\\main.go:7:2", "C:\\case\\main.go", 7, 2, true},
		{"main.go:3", "", 0, 0, false},
		{"main.go:x:y", "", 0, 0, false}} {
		file, line, column, ok := splitPosn(tc.posn)
		if ok != tc.want || file != tc.wantFile || line != tc.wantLine || column != tc.wantCol {
			t.Errorf("splitPosn(%q) = %q, %d, %d, %v; want %q, %d, %d, %v", tc.posn, file, line, column, ok, tc.wantFile, tc.wantLine, tc.wantCol, tc.want)
		}
	}
}

// TestBareFunction pins the function-name normalization both arms' names go
// through before matching.
func TestBareFunction(t *testing.T) {
	for _, tc := range []struct{ canonical, want string }{
		{"example.com/golem/corpus/mem-ptr-roundtrip.load", "load"},
		{"example.com/golem/corpus/pkg.(*Frame).render", "render"},
		{"doubleFree", "doubleFree"},
		{"", ""},
	} {
		if got := bareFunction(tc.canonical); got != tc.want {
			t.Errorf("bareFunction(%q) = %q, want %q", tc.canonical, got, tc.want)
		}
	}
}

// roundTrip is the statement unsafeptr and golem's PTR-001 both flag: a
// uintptr held in a package variable converted back to a pointer.
const roundTrip = "\t_ = *(*byte)(unsafe.Pointer(stored))\n"

// writeCase writes one module as a corpus case under root.
func writeCase(t *testing.T, root, name string, files map[string]string) {
	t.Helper()
	files["go.mod"] = "module example.com/" + name + "\n\ngo 1.25\n"
	for rel, content := range files {
		path := filepath.Join(root, name, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// runSynthetic compares the cases under root and returns them by name.
func runSynthetic(t *testing.T, root string) map[string]Case {
	t.Helper()
	skipIfShort(t, "runs golem and go vet over synthetic cases")
	document, err := Run(Options{CorpusRoot: root, All: true, ToolVersion: "test"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := map[string]Case{}
	for _, result := range document.Cases {
		out[result.Name] = result
	}
	return out
}

// TestRunSyntheticCases drives the whole comparison over small modules, one
// per reviewed failure: a case with a subpackage, methods and init functions
// that share a name, a closure, and a case that mixes cgo and non-cgo files.
func TestRunSyntheticCases(t *testing.T) {
	root := t.TempDir()
	prefix := "package p\n\nimport \"unsafe\"\n\nvar stored uintptr\n\n"
	writeCase(t, root, "multi", map[string]string{
		"main.go":    prefix + "func load() {\n" + roundTrip + "}\n",
		"sub/sub.go": "package sub\n\nimport \"unsafe\"\n\nvar stored uintptr\n\nfunc other() {\n" + roundTrip + "}\n",
	})
	writeCase(t, root, "meth", map[string]string{
		"main.go": prefix + "type A struct{}\ntype B struct{}\n\nfunc (A) load(p *byte, n int) {\n\t_ = unsafe.Slice(p, n)\n}\n\nfunc (*B) load() {\n" + roundTrip + "}\n",
	})
	writeCase(t, root, "inits", map[string]string{
		"main.go": "package p\n\nimport \"unsafe\"\n\nvar (\n\tstored uintptr\n\tbase   *byte\n\toffset int\n)\n\n" + "func init() {\n\t_ = unsafe.Add(unsafe.Pointer(base), offset)\n}\n\nfunc init() {\n" + roundTrip + "}\n",
	})
	writeCase(t, root, "clos", map[string]string{
		"main.go": prefix + "func outer() func() {\n\treturn func() {\n" + roundTrip + "\t}\n}\n",
	})
	writeCase(t, root, "mixed", map[string]string{
		"main.go": prefix + "func load() {\n" + roundTrip + "}\n",
		"cgo.go":  "package p\n\nimport (\n\t\"C\"\n)\n\nfunc c() {}\n",
	})
	cases := runSynthetic(t, root)

	multi := cases["multi"]
	if multi.Vet.Status != VetOK || len(multi.Vet.Findings) != 2 {
		t.Fatalf("multi: vet = %s with %d findings (%s), want both packages' diagnostics", multi.Vet.Status, len(multi.Vet.Findings), multi.Vet.Reason)
	}
	if len(multi.Agreed) != 2 || multi.Agreed[0].File != "main.go" || multi.Agreed[1].File != "sub/sub.go" || len(multi.GolemOnly) != 0 || len(multi.VetOnly) != 0 {
		t.Errorf("multi: agreed = %+v, golemOnly = %+v, vetOnly = %+v, want one agreement per package", multi.Agreed, multi.GolemOnly, multi.VetOnly)
	}

	meth := cases["meth"]
	if len(meth.Agreed) != 1 || meth.Agreed[0].Function != "B.load" || len(meth.GolemOnly) != 1 || meth.GolemOnly[0].Function != "A.load" || len(meth.VetOnly) != 0 {
		t.Errorf("meth: agreed = %+v, golemOnly = %+v, vetOnly = %+v, want B.load agreed and A.load golem-only", meth.Agreed, meth.GolemOnly, meth.VetOnly)
	}

	inits := cases["inits"]
	// Both init functions are named init; only the second holds the round
	// trip vet flags, so the pair must come from the declaration and not the
	// name.
	if len(inits.Agreed) != 1 || len(inits.GolemOnly) != 1 || len(inits.VetOnly) != 0 || inits.GolemOnly[0].Line >= inits.Agreed[0].Golem.Line {
		t.Errorf("inits: agreed = %+v, golemOnly = %+v, vetOnly = %+v, want the second init agreed and the first golem-only", inits.Agreed, inits.GolemOnly, inits.VetOnly)
	}

	clos := cases["clos"]
	if len(clos.Agreed) != 1 || clos.Agreed[0].Function != "outer" {
		t.Errorf("clos: agreed = %+v, want the closure matched to its enclosing outer", clos.Agreed)
	}

	mixed := cases["mixed"]
	if !mixed.ImportsC || mixed.Vet.Status != VetOK || len(mixed.Agreed) != 1 {
		t.Errorf("mixed: importsC = %v, vet = %s (%s), agreed = %+v, want vet to run on the non-cgo file", mixed.ImportsC, mixed.Vet.Status, mixed.Vet.Reason, mixed.Agreed)
	}
}

// TestRunThroughSymlinkedRoot is the reproducer for a corpus reached through
// a symbolic link, as macOS's /tmp is: the agreements survive and the record
// holds no absolute host path.
func TestRunThroughSymlinkedRoot(t *testing.T) {
	skipIfShort(t, "runs golem and go vet over a synthetic case")
	real := t.TempDir()
	writeCase(t, real, "link", map[string]string{
		"main.go": "package p\n\nimport \"unsafe\"\n\nvar stored uintptr\n\nfunc load() {\n" + roundTrip + "}\n",
	})
	linkRoot := filepath.Join(t.TempDir(), "corpus-link")
	if err := os.Symlink(real, linkRoot); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	document, err := Run(Options{CorpusRoot: linkRoot, All: true, ToolVersion: "test"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(document.Cases) != 1 || len(document.Cases[0].Agreed) != 1 {
		t.Fatalf("cases = %+v, want the one agreement to survive the link", document.Cases)
	}
	raw, err := document.JSONBytes()
	if err != nil {
		t.Fatal(err)
	}
	resolved, _ := filepath.EvalSymlinks(real)
	for _, host := range []string{real, linkRoot, resolved} {
		if strings.Contains(string(raw)+string(document.Markdown()), host) {
			t.Errorf("the record contains the host path %s", host)
		}
	}
}

// TestRelToCase covers the path normalisation both arms share, including a
// symlinked spelling of the case directory and a path outside it.
func TestRelToCase(t *testing.T) {
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "main.go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	if got := relToCase(filepath.Join(real, "main.go"), real); got != "main.go" {
		t.Errorf("under the case: %q", got)
	}
	if got := relToCase(filepath.Join(link, "main.go"), real); got != "main.go" {
		t.Errorf("through a link: %q", got)
	}
	if got := relToCase(filepath.Join(t.TempDir(), "x.go"), real); got != externalPrefix+"x.go" {
		t.Errorf("outside the case: %q", got)
	}
	if got := relToCase("sub/x.go", real); got != "sub/x.go" {
		t.Errorf("already relative: %q", got)
	}
}

// TestVetArmRecordsErrors checks the failure paths of the vet arm: a package
// that does not build is an errored run with the tool's words as the reason,
// and a case with no loadable file is unavailable.
func TestVetArmRecordsErrors(t *testing.T) {
	skipIfShort(t, "runs go vet over synthetic cases")
	root := t.TempDir()
	writeCase(t, root, "broken", map[string]string{"main.go": "package p\n\nfunc f() { undefinedName() }\n"})
	writeCase(t, root, "onlycgo", map[string]string{"main.go": "package p\n\nimport \"C\"\n\nfunc f() {}\n"})
	for name, want := range map[string]string{"broken": VetErrored, "onlycgo": VetUnavailable} {
		dir := filepath.Join(root, name)
		index, importsCgo, err := indexCase(dir)
		if err != nil {
			t.Fatal(err)
		}
		run := vetArm(dir, index, importsCgo)
		if run.Status != want || run.Reason == "" {
			t.Errorf("%s: vet = %q with reason %q, want %q with a reason", name, run.Status, run.Reason, want)
		}
	}
}

// TestPinnedEnvOverridesTheShell checks that go's configuration variables
// from the invoking shell do not reach the vet arm, and that PWD names the
// directory the command runs in.
func TestPinnedEnvOverridesTheShell(t *testing.T) {
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOWORK", "/somewhere/go.work")
	t.Setenv("GOENV", "/somewhere/env")
	t.Setenv("GOPROXY", "https://proxy.example")
	t.Setenv("PWD", "/not/the/case")
	env := pinnedEnv("/the/case")
	last := map[string]string{}
	count := map[string]int{}
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		last[key] = value
		count[key]++
	}
	for key, want := range map[string]string{"GOFLAGS": "", "GOWORK": "off", "GOENV": "off", "GOPROXY": "off", "GOTOOLCHAIN": "local", "PWD": "/the/case"} {
		if got, ok := last[key]; !ok || got != want || count[key] != 1 {
			t.Errorf("%s = %q (%d entries), want exactly %q", key, got, count[key], want)
		}
	}
}

// TestMatchFindingsNeverPairsUnresolvedFunctions checks that findings no
// declaration covers stay unpaired, even when both sit at the same place.
func TestMatchFindingsNeverPairsUnresolvedFunctions(t *testing.T) {
	result := Case{
		Golem: []Finding{{RuleID: "GOLEM-MS-PTR-001", File: "gone.go", Line: 3}},
		Vet:   VetRun{Findings: []VetFinding{{Analyzer: "unsafeptr", File: "gone.go", Line: 3}}},
	}
	matchFindings(&result, caseIndex{})
	if len(result.Agreed) != 0 || len(result.GolemOnly) != 1 || len(result.VetOnly) != 1 {
		t.Errorf("agreed = %+v, golemOnly = %+v, vetOnly = %+v, want no pairing", result.Agreed, result.GolemOnly, result.VetOnly)
	}
}
