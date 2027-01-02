package main

import (
	"slices"
	"strings"
	"testing"
)

// A package can provide thousands of names, which are all in one line.
func TestLongDatabaseLines(t *testing.T) {
	requirePatchedReaders(t)
	apk := func(provides int) string {
		return "P:first\nV:1-r0\nA:x86_64\np:" + strings.Repeat("x ", provides/2) + "\n\nP:second\nV:1-r0\nA:x86_64\n\n"
	}
	dpkg := func(provides int) string {
		const fields = "Status: install ok installed\nVersion: 1\nArchitecture: amd64\n"
		return "Package: first\n" + fields + "Provides: " + strings.Repeat("x,", provides/2) + "x\n\nPackage: second\n" + fields + "\n"
	}
	for path, database := range map[string]func(int) string{
		"lib/apk/db/installed":     apk,
		"var/lib/apk/db/installed": apk,
		"var/lib/dpkg/status":      dpkg,
	} {
		for length, want := range map[int][]string{1_100_000: {"first", "second"}, 17 << 20: nil} {
			t.Run(path, func(t *testing.T) {
				rootfs := t.TempDir()
				if strings.Contains(path, "dpkg") {
					writeFile(t, rootfs, "etc/debian_version", "12.5\n", 0o644)
				} else {
					writeFile(t, rootfs, "etc/alpine-release", "3.20.0\n", 0o644)
				}
				writeFile(t, rootfs, path, database(length), 0o644)
				bom, warnings := scanWithWarnings(t, rootfs)
				names := packageNames(bom)
				slices.Sort(names)
				if want != nil {
					if !slices.Equal(names, want) || warnings != "" {
						t.Errorf("packages %q, warnings %q", names, warnings)
					}
				} else if slices.Contains(names, "second") || !strings.Contains(warnings, "cdxgen-warning: package-database-incomplete") ||
					!strings.Contains(warnings, path) {
					t.Errorf("packages %q, warnings %q", names, warnings)
				}
			})
		}
	}
}
