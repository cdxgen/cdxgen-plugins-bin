package main

import (
	"archive/zip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

const (
	canaryDep        = "cdxcanary.corp.invalid/dep"
	canaryTransitive = "cdxcanary.corp.invalid/trans"
)

// recorder is a local server that stands in for the module proxy and for the
// HTTP proxy of every other request, and records what it was asked.
type recorder struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	r := &recorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, req.Method+" "+req.Host+req.URL.Path)
		r.mu.Unlock()
		http.Error(w, "refused by the test recorder", http.StatusForbidden)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recorder) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

// offlineFixture is a module that depends on two canary modules, a file
// module proxy that serves them, and an empty module cache.
type offlineFixture struct {
	app      string
	proxy    string
	recorder *recorder
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// publishModule adds module@v1.0.0 to the file proxy at root.
func publishModule(t *testing.T, root, module string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(root, filepath.FromSlash(module), "@v")
	writeFiles(t, dir, map[string]string{
		"list":        "v1.0.0\n",
		"v1.0.0.info": `{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}`,
		"v1.0.0.mod":  files["go.mod"],
	})
	archive, err := os.Create(filepath.Join(dir, "v1.0.0.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	writer := zip.NewWriter(archive)
	for name, content := range files {
		entry, err := writer.Create(module + "@v1.0.0/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
}

// goIn runs a go command in dir with extra environment settings.
func goIn(t *testing.T, dir string, env []string, args ...string) {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func newOfflineFixture(t *testing.T) *offlineFixture {
	t.Helper()
	root := t.TempDir()
	f := &offlineFixture{app: filepath.Join(root, "app"), proxy: filepath.Join(root, "proxy"), recorder: newRecorder(t)}
	publishModule(t, f.proxy, canaryTransitive, map[string]string{
		"go.mod": "module " + canaryTransitive + "\n\ngo 1.24\n",
		"t.go":   "package trans\n\nfunc T() string { return \"t\" }\n",
	})
	publishModule(t, f.proxy, canaryDep, map[string]string{
		"go.mod": "module " + canaryDep + "\n\ngo 1.24\n\nrequire " + canaryTransitive + " v1.0.0\n",
		"d.go":   "package dep\n\nimport \"" + canaryTransitive + "\"\n\nfunc D() string { return trans.T() }\n",
	})
	writeFiles(t, f.app, map[string]string{
		"go.mod":  "module example.test/app\n\ngo 1.24\n\nrequire " + canaryDep + " v1.0.0\n\nrequire " + canaryTransitive + " v1.0.0 // indirect\n",
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"" + canaryDep + "\"\n)\n\nfunc main() { fmt.Println(dep.D()) }\n",
	})

	// Nothing from the caller's go settings or caches may reach the test.
	for key, value := range map[string]string{
		"GOENV": "off", "GOFLAGS": "-modcacherw", "GOWORK": "", "GOPATH": filepath.Join(root, "gopath"),
		"GOMODCACHE": filepath.Join(root, "modcache"), "GOPRIVATE": "", "GONOPROXY": "", "GONOSUMDB": "",
		"GOSUMDB": "off", "GOVCS": "", "GOTOOLCHAIN": "local", "NO_PROXY": "", "no_proxy": "",
	} {
		t.Setenv(key, value)
	}
	// go.sum comes from a download into a cache that is then left behind.
	// It lies outside root, which one test analyses as a workspace.
	warm := t.TempDir()
	goIn(t, f.app, []string{"GOPROXY=" + f.proxyURL(), "GOMODCACHE=" + warm}, "mod", "download", "all")
	goIn(t, f.app, []string{"GOPROXY=" + f.proxyURL(), "GOMODCACHE=" + warm}, "mod", "tidy")

	for _, key := range []string{"GOPROXY", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(key, f.recorder.URL)
	}
	return f
}

// proxyURL is the file proxy as a GOPROXY value. A Windows path starts with a
// drive letter, which needs a slash before it to not be read as a host name.
func (f *offlineFixture) proxyURL() string {
	return "file:///" + strings.TrimPrefix(filepath.ToSlash(f.proxy), "/")
}

// download puts one canary module into the fixture's module cache.
func (f *offlineFixture) download(t *testing.T, module string) {
	t.Helper()
	goIn(t, f.app, []string{"GOPROXY=" + f.proxyURL()}, "mod", "download", module+"@v1.0.0")
}

func (f *offlineFixture) analyze(t *testing.T, args ...string) (*model.Report, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "report.json")
	runErr := run(append([]string{"analyze", "--dir", f.app, "--out", out}, args...), io.Discard, io.Discard)
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("no report: %v (run: %v)", err, runErr)
	}
	var report model.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	return &report, runErr
}

func missingModules(report *model.Report) []string {
	var out []string
	for _, diagnostic := range report.Diagnostics {
		if diagnostic.Kind == "missing-module" {
			module, _, _ := strings.Cut(diagnostic.Message, " is not in the module cache")
			out = append(out, module)
		}
	}
	return out
}

func importPaths(report *model.Report) []string {
	var out []string
	for _, usage := range report.Imports {
		out = append(out, usage.Path)
	}
	return out
}

// checkOffline runs golem with --offline and requires a completed run that
// asked the recorder for nothing and reports exactly the missing modules.
func (f *offlineFixture) checkOffline(t *testing.T, missing ...string) *model.Report {
	t.Helper()
	before := len(f.recorder.requests())
	report, err := f.analyze(t, "--offline")
	if err != nil {
		t.Fatalf("golem --offline: %v", err)
	}
	if asked := f.recorder.requests()[before:]; len(asked) != 0 {
		t.Fatalf("golem --offline made requests: %v", asked)
	}
	if report.Runtime.NetworkMode != "offline" {
		t.Errorf("runtime.networkMode = %q", report.Runtime.NetworkMode)
	}
	if got := missingModules(report); !slices.Equal(got, missing) {
		t.Errorf("missing modules = %v, want %v (diagnostics: %v)", got, missing, report.Diagnostics)
	}
	return report
}

// checkControl runs golem without --offline, which must reach the recorder
// with a request containing want, or the offline assertions prove nothing.
func (f *offlineFixture) checkControl(t *testing.T, want string) {
	t.Helper()
	before := len(f.recorder.requests())
	report, _ := f.analyze(t)
	if report.Runtime.NetworkMode != "default" {
		t.Errorf("runtime.networkMode = %q", report.Runtime.NetworkMode)
	}
	asked := f.recorder.requests()[before:]
	if !slices.ContainsFunc(asked, func(request string) bool { return strings.Contains(request, want) }) {
		t.Fatalf("control without --offline did not request %q: %v", want, asked)
	}
}

func TestOfflineCachedDependencies(t *testing.T) {
	f := newOfflineFixture(t)
	f.download(t, canaryDep)
	f.download(t, canaryTransitive)
	report := f.checkOffline(t)
	if !slices.Contains(importPaths(report), canaryDep) {
		t.Errorf("imports = %v", importPaths(report))
	}
}

func TestOfflineVendoredDependencies(t *testing.T) {
	f := newOfflineFixture(t)
	goIn(t, f.app, []string{"GOPROXY=" + f.proxyURL()}, "mod", "vendor")
	// An empty cache, and the caller's -mod=mod, which would bypass vendor.
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOFLAGS", "-mod=mod -modcacherw")
	f.checkOffline(t)
}

func TestOfflineMissingModule(t *testing.T) {
	f := newOfflineFixture(t)
	f.checkOffline(t, canaryDep+"@v1.0.0")
	f.checkControl(t, "/cdxcanary.corp.invalid/dep/@v/")
}

func TestOfflineMissingTransitiveModule(t *testing.T) {
	f := newOfflineFixture(t)
	f.download(t, canaryDep)
	f.checkOffline(t, canaryTransitive+"@v1.0.0")
	f.checkControl(t, "/cdxcanary.corp.invalid/trans/@v/")
}

// Without go.sum the go command does not get as far as the proxy setting.
func TestOfflineMissingModuleWithoutGoSum(t *testing.T) {
	f := newOfflineFixture(t)
	f.download(t, canaryTransitive)
	if err := os.Remove(filepath.Join(f.app, "go.sum")); err != nil {
		t.Fatal(err)
	}
	f.checkOffline(t, canaryDep+"@v1.0.0")
	// A cached module is not missing for lack of a go.sum line.
	f.download(t, canaryDep)
	if err := os.Remove(filepath.Join(f.app, "go.sum")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	f.checkOffline(t)
}

// A module matching GOPRIVATE is fetched from its own host, which
// GOPROXY=off does not stop.
func TestOfflinePrivateModuleIsNotFetchedDirectly(t *testing.T) {
	f := newOfflineFixture(t)
	t.Setenv("GOPRIVATE", "cdxcanary.corp.invalid")
	f.checkOffline(t, canaryDep+"@v1.0.0")
	f.checkControl(t, "CONNECT cdxcanary.corp.invalid:443")
}

// The settings in the file GOENV names must not undo --offline.
func TestOfflineWinsOverGoEnvFile(t *testing.T) {
	f := newOfflineFixture(t)
	goEnv := filepath.Join(t.TempDir(), "env")
	writeFiles(t, filepath.Dir(goEnv), map[string]string{"env": "GOPROXY=" + f.recorder.URL + "\nGONOPROXY=cdxcanary.corp.invalid\nGOFLAGS=-mod=mod\n"})
	t.Setenv("GOENV", goEnv)
	t.Setenv("GOPROXY", "")
	t.Setenv("GOFLAGS", "")
	f.checkOffline(t, canaryDep+"@v1.0.0")
	f.checkControl(t, "cdxcanary.corp.invalid")
}

func TestOfflineDoesNotDownloadAToolchain(t *testing.T) {
	f := newOfflineFixture(t)
	writeFiles(t, f.app, map[string]string{"go.mod": "module example.test/app\n\ngo 1.99.0\n", "main.go": "package main\n\nfunc main() {}\n"})
	t.Setenv("GOTOOLCHAIN", "auto")
	before := len(f.recorder.requests())
	_, err := f.analyze(t, "--offline")
	if err == nil || !strings.Contains(err.Error(), "1.99.0") {
		t.Errorf("want a load failure naming the required go version, got %v", err)
	}
	if asked := f.recorder.requests()[before:]; len(asked) != 0 {
		t.Fatalf("golem --offline made requests: %v", asked)
	}
	f.checkControl(t, "golang.org/toolchain")
}

func TestOfflineWorkspaceAndSubmodules(t *testing.T) {
	f := newOfflineFixture(t)
	root := filepath.Dir(f.app)
	writeFiles(t, root, map[string]string{"go.work": "go 1.24\n\nuse ./app\n"})
	writeFiles(t, filepath.Join(root, "second"), map[string]string{"go.mod": "module example.test/second\n\ngo 1.24\n", "main.go": "package main\n\nfunc main() {}\n"})
	if err := os.RemoveAll(f.proxy); err != nil {
		t.Fatal(err)
	}
	f.app = root
	f.checkOffline(t, canaryDep+"@v1.0.0")
}

// Before go 1.17 the go command needs the go.mod of every requirement to build
// the module graph, so nothing loads; the report still names the module.
func TestOfflineUnloadableModuleGraph(t *testing.T) {
	f := newOfflineFixture(t)
	data, err := os.ReadFile(filepath.Join(f.app, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(t, f.app, map[string]string{"go.mod": strings.Replace(string(data), "go 1.24", "go 1.16", 1)})
	report, err := f.analyze(t, "--offline")
	if err == nil || isUsage(err) {
		t.Errorf("want a runtime error, got %v", err)
	}
	if got := missingModules(report); !slices.Equal(got, []string{canaryDep + "@v1.0.0"}) {
		t.Errorf("missing modules = %v (diagnostics: %v)", got, report.Diagnostics)
	}
	if asked := f.recorder.requests(); len(asked) != 0 {
		t.Fatalf("golem --offline made requests: %v", asked)
	}
}

// golem builds the offline settings for its children only.
func TestOfflineLeavesProcessEnvironment(t *testing.T) {
	f := newOfflineFixture(t)
	before := os.Environ()
	f.checkOffline(t, canaryDep+"@v1.0.0")
	if after := os.Environ(); !slices.Equal(before, after) {
		t.Errorf("process environment changed: %v", after)
	}
}
