package analyzer

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

func fixtureReport(t *testing.T, name string) *model.Report {
	t.Helper()
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", name), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Crypto == nil {
		t.Fatal("expected crypto evidence")
	}
	return report
}

// compareUses holds the operations of every line of a fixture's main.go
// against the text after "//=", with " / " between two of them. A line
// without the text must report nothing.
func compareUses(t *testing.T, name string, report *model.Report, describe func(model.CryptoOperation) string) {
	t.Helper()
	got := map[string][]string{}
	for _, operation := range report.Crypto.Operations {
		key := at(operation.Range)
		got[key] = append(got[key], describe(operation))
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for i, line := range strings.Split(string(data), "\n") {
		var want []string
		if _, text, ok := strings.Cut(line, " //= "); ok {
			want = strings.Split(text, " / ")
			checked += len(want)
		}
		values := got[at(rangeAt("main.go", i+1))]
		slices.Sort(values)
		slices.Sort(want)
		if !slices.Equal(values, want) {
			t.Errorf("%s:%d %s\n\tgot  %q\n\twant %q", name, i+1, strings.TrimSpace(line), values, want)
		}
	}
	if checked != len(report.Crypto.Operations) {
		t.Errorf("%s: %d operations annotated, %d reported", name, checked, len(report.Crypto.Operations))
	}
}

// TestTLSUses holds what counts as a use of TLS: a call that makes, accepts
// or drives a connection, a key pair, and a configuration that is built,
// changed or given to a library.
func TestTLSUses(t *testing.T) {
	report := fixtureReport(t, "tlsuses")
	compareUses(t, "tlsuses", report, func(operation model.CryptoOperation) string {
		text := operation.OperationType
		if operation.Algorithm != "TLS" {
			text += " " + operation.Algorithm
		}
		for _, key := range []string{"role", "settings", "clientAuth"} {
			if value := operation.Properties[key]; value != "" {
				text += " " + key + "=" + value
			}
		}
		if operation.Symbol == "" {
			t.Errorf("%s: %s has no symbol", at(operation.Range), text)
		}
		return text
	})
	// One record stands for the use of TLS as a whole. It has no properties,
	// which is how a consumer tells it from the record of one configuration.
	generic := 0
	for _, protocol := range report.Crypto.Protocols {
		if protocol.Properties == nil {
			generic++
		}
	}
	if generic != 1 {
		t.Errorf("%d TLS records without properties, want 1", generic)
	}
	symbols := map[string]string{}
	for _, operation := range report.Crypto.Operations {
		symbols[at(operation.Range)] += operation.Symbol + " "
	}
	for text, want := range map[string]string{
		"_ = &http.Server{TLSConfig: cfg}": "net/http.TLSConfig ",
		"base.TLSClientConfig = cfg":       "net/http.TLSClientConfig ",
		"_ = &tls.Config{}":                "crypto/tls.Config ",
	} {
		if got := symbols[lineOf(t, "tlsuses", text)]; got != want {
			t.Errorf("%q has the symbols %q, want %q", text, got, want)
		}
	}
}

// lineOf is the place of the first line of a fixture's main.go that starts
// with text.
func lineOf(t *testing.T, name, text string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), text) {
			return at(rangeAt("main.go", i+1))
		}
	}
	t.Fatalf("%s has no line %q", name, text)
	return ""
}

// TestCryptoFamilies holds the functions beside the first ones of each
// catalog family, and that constants, sizes and key accessors report nothing.
func TestCryptoFamilies(t *testing.T) {
	report := fixtureReport(t, "cryptofamilies")
	compareUses(t, "cryptofamilies", report, func(operation model.CryptoOperation) string {
		return operation.OperationType + " " + operation.Algorithm
	})
	families := map[string]string{}
	for _, library := range report.Crypto.Libraries {
		families[library.Path] = library.Family
	}
	for path, family := range map[string]string{"golang.org/x/crypto/ssh": "x-crypto", "crypto/cipher": "cipher-mode", "crypto/elliptic": "curve", "crypto/rand": "random"} {
		if families[path] != family {
			t.Errorf("library %s has the family %q, want %q", path, families[path], family)
		}
	}
}

// TestSecuritySignalsNameUses holds that a package rule of the security
// signals needs a call or a value that is built, and that the http-client
// rules mean the package functions.
func TestSecuritySignalsNameUses(t *testing.T) {
	dir := t.TempDir()
	source := `package main

import (
	"crypto/md5"
	"crypto/tls"
	"html/template"
	"net/http"
	"os/exec"
	"reflect"
	"syscall"
	"unsafe"
)

func used(client *http.Client, text string) {
	_ = md5.Sum(nil)                        // weak-crypto
	_ = &tls.Config{}                       // tls
	_, _ = tls.Dial("tcp", "h:443", nil)    // tls
	_, _ = http.Get("http://h")             // http-client
	cmd := &exec.Cmd{}                      // process-execution
	cmd.Dir = "/"                           // process-execution
	_ = syscall.Getpid()                    // syscall
	_ = reflect.ValueOf(cmd)                // reflection
	_ = unsafe.Pointer(cmd)                 // unsafe
	_ = template.HTML(text)                 // template
	_ = template.FuncMap{"a": text}         // template
}

func marked(text template.HTML, functions template.FuncMap) template.HTML { return text }

func named(header http.Header, client *http.Client, cmd *exec.Cmd, kind reflect.Kind, err syscall.Errno) string {
	_, _ = client.Get("http://h")
	_, _ = tls.VersionTLS12, md5.Size
	_, _ = reflect.Kind(1), tls.CurveID(29)
	_, _ = syscall.SIGTERM, kind == reflect.String
	_ = tls.Certificate{}
	_ = tls.VersionName(0) + err.Error()
	return header.Get("Accept")
}

func main() {}
`
	for name, text := range map[string]string{"go.mod": "module example.com/signals\n\ngo 1.27\n", "main.go": source} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Analyze(Options{Dir: dir, IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int][]string{}
	for _, signal := range report.SecuritySignals {
		line := signal.Range.Start.Line
		got[line] = append(got[line], signal.Category)
	}
	for i, line := range strings.Split(source, "\n") {
		// The import of syscall and unsafe is a signal of its own.
		if i < 12 {
			continue
		}
		var want []string
		if _, category, ok := strings.Cut(line, " // "); ok {
			want = []string{category}
		}
		if !slices.Equal(got[i+1], want) {
			t.Errorf("line %d %s: got %v, want %v", i+1, strings.TrimSpace(line), got[i+1], want)
		}
	}
}
