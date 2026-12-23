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
