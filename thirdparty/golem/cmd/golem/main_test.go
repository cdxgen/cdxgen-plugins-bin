package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A load that resolves nothing still writes the report, and is a runtime error.
func TestAnalyzeFailedLoadWritesReportAndFails(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("not a go.mod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	err := run([]string{"analyze", "--dir", root, "--out", out}, &stdout, &stderr)
	if err == nil || isUsage(err) || isExpectations(err) || !strings.Contains(err.Error(), "go.mod") {
		t.Fatalf("err = %v", err)
	}
	data, readErr := os.ReadFile(out)
	if readErr != nil || !bytes.Contains(data, []byte(`"diagnostics"`)) {
		t.Fatalf("report = %s, err = %v", data, readErr)
	}
}

func TestAnalyzeBuildSettingsFlags(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":       "module example.com/app\n\ngo 1.24\n",
		"main.go":      "package main\n\nfunc main() {}\n",
		"overlay.json": `{"Replace": {}}`,
		"bad.json":     `{"replaced": {}}`,
	})
	for _, args := range [][]string{
		{"--overlay", filepath.Join(root, "missing.json")},
		{"--overlay", filepath.Join(root, "bad.json")},
		{"--mod", "modfile"},
		{"--mod", "mod", "--offline"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(append([]string{"analyze", "--dir", root}, args...), &stdout, &stderr); !isUsage(err) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
	// A relative overlay is found from the working directory, not from --dir.
	t.Chdir(filepath.Dir(root))
	var stdout, stderr bytes.Buffer
	if err := run([]string{"analyze", "--dir", root, "--mod", "readonly", "--overlay", filepath.Join(filepath.Base(root), "overlay.json")}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"modFlag":"readonly"`, `"overlay":"overlay.json"`, `"buildSettings":true`, `"modulesComplete":true`} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the report has no %s", want)
		}
	}
	// Callers look for the flags here before they use them.
	stderr.Reset()
	_ = run([]string{"analyze", "-h"}, &stdout, &stderr)
	if help := stderr.String(); !strings.Contains(help, "-overlay") || !strings.Contains(help, "-mod ") {
		t.Errorf("analyze -h does not name the flags: %s", help)
	}
}
