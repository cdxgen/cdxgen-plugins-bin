package vetarm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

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
// what the harness computes: same cases, same agreement counts, same cgo
// statuses. The diagnostic messages inside may name toolchain-specific
// wording, so nothing compares text beyond the counts.
func TestCommittedArmsDocumentMatchesRun(t *testing.T) {
	skipIfShort(t, "shares the comparison the cases test ran")
	document, err := runOnce()
	if err != nil {
		t.Fatalf("vet comparison failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "arms", JSONName))
	if err != nil {
		t.Fatalf("reading the committed comparison: %v", err)
	}
	var committed Document
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatalf("the committed %s does not parse: %v", JSONName, err)
	}
	if len(committed.Cases) != len(document.Cases) {
		t.Fatalf("the committed document holds %d cases, the run produced %d; regenerate it with golem vet-compare", len(committed.Cases), len(document.Cases))
	}
	for i, result := range document.Cases {
		other := committed.Cases[i]
		if other.Name != result.Name {
			t.Errorf("committed case %d = %s, want %s", i, other.Name, result.Name)
			continue
		}
		if other.ImportsC != result.ImportsC || other.Vet.Status != result.Vet.Status {
			t.Errorf("%s: the committed vet arm says status %q (importsC %v), the run says %q (%v)", result.Name, other.Vet.Status, other.ImportsC, result.Vet.Status, result.ImportsC)
		}
		if len(other.Golem) != len(result.Golem) || len(other.Agreed) != len(result.Agreed) || len(other.GolemOnly) != len(result.GolemOnly) || len(other.VetOnly) != len(result.VetOnly) {
			t.Errorf("%s: the committed counts (golem %d, agreed %d, golemOnly %d, vetOnly %d) drifted from the run's (golem %d, agreed %d, golemOnly %d, vetOnly %d); regenerate the document with golem vet-compare",
				result.Name, len(other.Golem), len(other.Agreed), len(other.GolemOnly), len(other.VetOnly), len(result.Golem), len(result.Agreed), len(result.GolemOnly), len(result.VetOnly))
		}
	}
	if committed.Summary != document.Summary {
		t.Errorf("the committed summary %+v drifted from the run's %+v; regenerate the document with golem vet-compare", committed.Summary, document.Summary)
	}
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
			{"posn": "` + filepath.Join(dir, "main.go") + `:3:8", "end": "` + filepath.Join(dir, "main.go") + `:3:20", "message": "possible misuse of unsafe.Pointer"}
		],
		"cgocall": [
			{"posn": "` + filepath.Join(dir, "main.go") + `:3:2", "end": "", "message": "passing Go pointer to C"}
		]
	}
}`
	lookups, err := functionIndex(dir)
	if err != nil {
		t.Fatalf("function index: %v", err)
	}
	findings, err := parseVetJSON(output, dir, lookups)
	if err != nil {
		t.Fatalf("parseVetJSON: %v", err)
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

	if _, err := parseVetJSON("not json", dir, lookups); err == nil {
		t.Error("garbage output parsed without an error")
	}
	if _, err := parseVetJSON("", dir, lookups); err == nil {
		t.Error("empty output parsed without an error")
	}
	broken := `{"pkg": {"unsafeptr": [{"posn": "no-position-here", "message": "m"}]}}`
	if _, err := parseVetJSON(broken, dir, lookups); err == nil {
		t.Error("a diagnostic without a parsable position parsed without an error")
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
	lookups, err := functionIndex(dir)
	if err != nil {
		t.Fatalf("function index: %v", err)
	}
	key := lookupKey(dir, filepath.Join(dir, "main.go"))
	// The source above puts first() on lines 3 to 5, the gap on line 6, and
	// second() on lines 7 to 9; line 10 is past the last function.
	for _, tc := range []struct {
		line int
		want string
	}{{3, "first"}, {4, "first"}, {5, "first"}, {6, ""}, {7, "second"}, {8, "second"}, {9, "second"}, {10, ""}} {
		if got := functionAt(lookups, key, tc.line); got != tc.want {
			t.Errorf("line %d resolved to %q, want %q", tc.line, got, tc.want)
		}
	}
	if got := functionAt(lookups, lookupKey(dir, filepath.Join(dir, "absent.go")), 3); got != "" {
		t.Errorf("a file outside the index resolved to %q, want empty", got)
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
