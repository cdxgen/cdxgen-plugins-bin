package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// Go starts the iteration over a small map at one of eight places. This many
// scans leave a wrong order unnoticed once in a hundred thousand runs.
const repeatedScans = 90

// The handling of several package databases is patched in the slim build only,
// see dpkg-status-files.patch and stable-results.patch in overlay/patches.
func requireStableResults(t *testing.T) {
	t.Helper()
	// Without the patch the last answer wins here.
	result := analyzer.NewAnalysisResult()
	for _, family := range []ftypes.OSType{ftypes.RedHat, ftypes.Debian} {
		result.Merge(&analyzer.AnalysisResult{OS: ftypes.OS{Family: family, Name: "1"}})
	}
	if result.OS.Family != ftypes.RedHat {
		t.Skip("the vendored Trivy is not patched in this build")
	}
}

// packageDependencies returns the sorted dependencies of every package, with
// "name@version" for a reference.
func packageDependencies(bom *cyclonedx.BOM) map[string][]string {
	names := make(map[string]string)
	for _, component := range *bom.Components {
		if component.PackageURL != "" {
			names[component.BOMRef] = component.Name + "@" + component.Version
		}
	}
	dependencies := make(map[string][]string)
	for _, dependency := range *bom.Dependencies {
		name, ok := names[dependency.Ref]
		if !ok {
			continue
		}
		dependencies[name] = []string{}
		if dependency.Dependencies != nil {
			for _, ref := range *dependency.Dependencies {
				dependencies[name] = append(dependencies[name], names[ref])
			}
		}
		slices.Sort(dependencies[name])
	}
	return dependencies
}

func assertDependencies(t *testing.T, got map[string][]string, want map[string][]string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("dependencies are %v, want %v", got, want)
	}
}

func TestDpkgDependenciesAcrossStatusFiles(t *testing.T) {
	requireStableResults(t)
	const (
		app = "Package: app\nVersion: 1:2.0-1\nArchitecture: amd64\nDepends: libfoo (>= 1) | libbar, tool\n"
		lib = "Package: libfoo\nVersion: 1.0-1\nArchitecture: amd64\n"
		// A package that only status.d has.
		tool = "Package: tool\nVersion: 3.0-1\nArchitecture: amd64\nDepends: libfoo\n"
		// The fields that the file for a package usually lacks.
		installed = "Status: install ok installed\n"
	)
	want := map[string][]string{
		"app@1:2.0-1":  {"libfoo@1.0-1", "tool@3.0-1"},
		"libfoo@1.0-1": {},
		"tool@3.0-1":   {"libfoo@1.0-1"},
	}
	files := map[string]string{
		"etc/debian_version":           "13.1\n",
		"var/lib/dpkg/status.d/app":    app,
		"var/lib/dpkg/status.d/libfoo": lib,
		"var/lib/dpkg/status.d/tool":   tool,
	}

	t.Run("status.d only", func(t *testing.T) {
		rootfs := t.TempDir()
		for name, content := range files {
			writeFile(t, rootfs, name, content, 0o644)
		}
		assertDependencies(t, packageDependencies(scannedBOM(t, rootfs)), want)
	})

	t.Run("both", func(t *testing.T) {
		rootfs := t.TempDir()
		for name, content := range files {
			writeFile(t, rootfs, name, content, 0o644)
		}
		writeFile(t, rootfs, "var/lib/dpkg/status", app+installed+"Maintainer: Someone <someone@example.test>\nSource: app-src (1.9-1)\n\n"+lib+installed, 0o644)
		writeFile(t, rootfs, "var/lib/dpkg/info/app.md5sums", "0  usr/bin/app\n", 0o644)
		writeFile(t, rootfs, "var/lib/dpkg/status.d/app.md5sums", "0  usr/bin/app\n0  usr/bin/extra\n", 0o644)
		for range repeatedScans {
			bom := scannedBOM(t, rootfs)
			assertDependencies(t, packageDependencies(bom), want)
			for _, component := range *bom.Components {
				if component.Name != "app" {
					continue
				}
				properties := make(map[string][]string)
				for _, property := range *component.Properties {
					name := strings.TrimPrefix(property.Name, "aquasecurity:trivy:")
					properties[name] = append(properties[name], property.Value)
				}
				for name, value := range map[string]string{
					propertyPackageStatus: "[install ok installed]",
					propertyPackageSource: "[app-src (1.9-1)]",
					"SrcName":             "[app-src]",
					"SrcVersion":          "[1.9]",
					propertyInstalledFile: "[/usr/bin/app /usr/bin/extra]",
				} {
					if got := fmt.Sprint(properties[name]); got != value {
						t.Fatalf("%s is %s, want %s", name, got, value)
					}
				}
				if component.Supplier == nil || component.Supplier.Name != "Someone <someone@example.test>" {
					t.Fatalf("supplier is %v", component.Supplier)
				}
			}
		}
	})
}

// The rpm and apk databases of one root filesystem can have a package each, and
// the one whose path comes first is kept.
func TestFirstPackageDatabaseWins(t *testing.T) {
	requireStableResults(t)
	info := func(filePath, maintainer string) ftypes.PackageInfo {
		return ftypes.PackageInfo{FilePath: filePath, Packages: ftypes.Packages{{
			ID: "tool@1-r0", Name: "tool", Version: "1-r0", Maintainer: maintainer,
		}}}
	}
	for _, paths := range [][2]string{
		{"lib/apk/db/installed", "usr/lib/apk/db/installed"},
		{"usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"},
		{"var/lib/rpm/Packages", "var/lib/rpm/rpmdb.sqlite"},
	} {
		for range repeatedScans {
			detail := applier.ApplyLayers([]ftypes.BlobInfo{{
				PackageInfos: []ftypes.PackageInfo{info(paths[1], "second"), info(paths[0], "first")},
			}})
			if len(detail.Packages) != 1 || detail.Packages[0].Maintainer != "first" {
				t.Fatalf("the packages of %v are %v", paths, detail.Packages)
			}
		}
	}
}

func TestOSDoesNotDependOnAnalyzerOrder(t *testing.T) {
	requireStableResults(t)
	tests := map[string]struct {
		answers []ftypes.OS
		want    ftypes.OS
	}{
		"Ubuntu with extended support": {
			[]ftypes.OS{
				{Family: ftypes.Debian, Name: "bookworm/sid"},
				{Family: ftypes.Ubuntu, Name: "24.04"},
				{Family: ftypes.Ubuntu, Extended: true},
			},
			ftypes.OS{Family: ftypes.Ubuntu, Name: "24.04", Extended: true},
		},
		"CentOS": {
			[]ftypes.OS{
				{Family: ftypes.RedHat, Name: "7.9.2009"},
				{Family: ftypes.CentOS, Name: "7"},
				{Family: ftypes.CentOS, Name: "7.9.2009"},
			},
			ftypes.OS{Family: ftypes.CentOS, Name: "7.9.2009"},
		},
		"files that disagree": {
			[]ftypes.OS{
				{Family: ftypes.Debian, Name: "13.1"},
				{Family: ftypes.RedHat, Name: "9.6"},
			},
			ftypes.OS{Family: ftypes.RedHat, Name: "9.6"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var try func(chosen, rest []ftypes.OS)
			try = func(chosen, rest []ftypes.OS) {
				if len(rest) == 0 {
					result := analyzer.NewAnalysisResult()
					for _, answer := range chosen {
						result.Merge(&analyzer.AnalysisResult{OS: answer})
					}
					if result.OS != tt.want {
						t.Errorf("%v gives %+v, want %+v", chosen, result.OS, tt.want)
					}
					return
				}
				for i := range rest {
					try(append(slices.Clone(chosen), rest[i]), slices.Delete(slices.Clone(rest), i, i+1))
				}
			}
			try(nil, tt.answers)
		})
	}
}
