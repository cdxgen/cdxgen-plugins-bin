package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/aquasecurity/trivy/pkg/log"
)

// captureWarnings returns the lines for programs that are written from now on.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	output := new(bytes.Buffer)
	previousOutput, previousLogger := warningOutput, slog.Default()
	warningOutput = output
	initLogger(false, true)
	t.Cleanup(func() {
		warningOutput = previousOutput
		slog.SetDefault(previousLogger)
	})
	return output
}

// scanWithWarnings scans as the rootfs command does and returns the warnings too.
func scanWithWarnings(t *testing.T, rootfs string) (*cyclonedx.BOM, string) {
	t.Helper()
	output := captureWarnings(t)
	return scannedBOM(t, rootfs), output.String()
}

func packageNames(bom *cyclonedx.BOM) []string {
	var names []string
	if bom.Components != nil {
		for _, component := range *bom.Components {
			if component.PackageURL != "" {
				names = append(names, component.Name)
			}
		}
	}
	return names
}

func TestWarningLines(t *testing.T) {
	var forPeople, forPrograms bytes.Buffer
	logger := slog.New(newWarningHandler(log.NewHandler(&forPeople, &log.Options{}), &forPrograms)).With(log.Prefix("rpm"))
	warn := func(pkg string) {
		logger.Warn("Left out", warningCode("some-code"), log.String("package", pkg), log.Int("entries", 2), log.Err(errors.New("no\nline break")))
	}
	warn("a")
	warn("a")
	logger.Warn("No code")
	const want = `cdxgen-warning: some-code {"entries":2,"err":"no\nline break","message":"Left out","package":"a"}` + "\n"
	if got := forPrograms.String(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := forPeople.String(); strings.Count(got, "Left out") != 1 || !strings.Contains(got, "No code") || strings.Contains(got, warningCodeKey) {
		t.Errorf("unexpected log: %q", got)
	}

	forPrograms.Reset()
	for i := range 3 * maxWarningsPerCode {
		warn(fmt.Sprint("p", i) + strings.Repeat("x", 10*maxWarningValue))
	}
	lines := strings.Split(strings.TrimSpace(forPrograms.String()), "\n")
	if len(lines) != maxWarningsPerCode || !strings.Contains(lines[len(lines)-1], "Further warnings") {
		t.Errorf("%d lines, the last one is %q", len(lines), lines[len(lines)-1])
	}
	for _, line := range lines {
		if len(line) > 2*maxWarningValue {
			t.Errorf("a line has %d bytes", len(line))
		}
	}
}

// --quiet turns the log off, but not the lines for programs.
func TestQuietScanWritesWarningLines(t *testing.T) {
	requirePatchedReaders(t)
	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
	writeFile(t, rootfs, "var/lib/rpm/rpmdb.sqlite", "SQLite format 3\x00 and nothing else", 0o644)
	bom, warnings := scanWithWarnings(t, rootfs)
	if names := packageNames(bom); len(names) != 0 {
		t.Errorf("unexpected packages: %q", names)
	}
	lines := strings.Split(strings.TrimSpace(warnings), "\n")
	for _, line := range lines {
		if !strings.HasPrefix(line, "cdxgen-warning: package-database-unreadable {") || !strings.Contains(line, `"file_path":"var/lib/rpm/rpmdb.sqlite"`) {
			t.Errorf("unexpected line: %q", line)
		}
	}
}
