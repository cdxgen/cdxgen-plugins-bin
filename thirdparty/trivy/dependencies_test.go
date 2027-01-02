package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// assertEdges scans the root filesystem twice and compares the dependencies of
// the packages, as "name@version" without the packages that have none.
func assertEdges(t *testing.T, rootfs string, want map[string][]string) {
	t.Helper()
	for range 2 {
		got := packageDependencies(scannedBOM(t, rootfs))
		for name, dependencies := range got {
			if len(dependencies) == 0 {
				delete(got, name)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("dependencies are %v, want %v", got, want)
		}
	}
}

func writeDpkgStatus(t *testing.T, rootfs string, stanzas ...string) {
	t.Helper()
	var status strings.Builder
	for _, stanza := range stanzas {
		name, fields, _ := strings.Cut(stanza, "\n")
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\n%s\n", name, fields)
		if !strings.Contains(fields, "Version:") {
			status.WriteString("Version: 1\n")
		}
		if !strings.Contains(fields, "Architecture:") {
			status.WriteString("Architecture: amd64\n")
		}
		status.WriteString("\n")
	}
	writeFile(t, rootfs, "var/lib/dpkg/status", strings.ReplaceAll(status.String(), "\n\nVersion", "\nVersion"), 0o644)
}

func TestDpkgDependencyFields(t *testing.T) {
	tests := map[string]struct {
		stanzas []string
		want    map[string][]string
	}{
		"Pre-Depends": {
			[]string{"app\nPre-Depends: libfoo (>= 1), absent\nDepends: libbar", "libfoo", "libbar"},
			map[string][]string{"app@1": {"libbar@1", "libfoo@1"}},
		},
		"virtual package": {
			[]string{"app\nDepends: awk", "mawk\nProvides: awk", "gawk\nProvides: awk\nDepends: awk"},
			map[string][]string{"app@1": {"gawk@1", "mawk@1"}, "gawk@1": {"mawk@1"}},
		},
		"versions of virtual packages": {
			[]string{
				"app\nDepends: api (>= 1:2~rc1)",
				"old\nProvides: api (= 1:1.9)",
				"exact\nProvides: other, api (= 1:2~rc1)",
				"new\nProvides: api (= 1:2)",
				"unversioned\nProvides: api",
			},
			map[string][]string{"app@1": {"exact@1", "new@1"}},
		},
		"alternatives": {
			[]string{"app\nDepends: one | two (>= 2) | absent | virtual", "one", "two", "three\nProvides: virtual"},
			map[string][]string{"app@1": {"one@1", "three@1", "two@1"}},
		},
		"architectures": {
			[]string{
				"app\nDepends: python:any, tool:i386, data, helper",
				"python\nMulti-Arch: allowed\nArchitecture: i386",
				"tool",
				"data\nArchitecture: all",
				"awk\nArchitecture: i386\nProvides: helper",
				"sed\nArchitecture: i386\nMulti-Arch: foreign\nProvides: helper",
			},
			map[string][]string{"app@1": {"data@1", "python@1", "sed@1"}},
		},
		"weak dependencies": {
			[]string{"app\nRecommends: one\nSuggests: one\nEnhances: one", "one"},
			map[string][]string{},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			writeDpkgStatus(t, rootfs, tt.stanzas...)
			// Trivy does not recognise this distribution, and then it does.
			writeFile(t, rootfs, "etc/os-release", "ID=somelinux\nVERSION_ID=1\n", 0o644)
			assertEdges(t, rootfs, tt.want)
			writeFile(t, rootfs, "etc/debian_version", "12.1\n", 0o644)
			assertEdges(t, rootfs, tt.want)
		})
	}
}

func rpmWith(name string, requires, provides []string, files ...string) rpmdb.PackageInfo {
	pkg := rpmdb.PackageInfo{
		Name: name, Version: "1", Release: "1", Arch: "noarch", Vendor: "Somebody",
		Requires: requires, Provides: append([]string{name}, provides...),
	}
	for i, file := range files {
		pkg.DirNames = append(pkg.DirNames, filepath.ToSlash(filepath.Dir(file))+"/")
		pkg.BaseNames = append(pkg.BaseNames, filepath.Base(file))
		pkg.DirIndexes = append(pkg.DirIndexes, int32(i))
		pkg.FileFlags = append(pkg.FileFlags, 0)
	}
	return pkg
}

func TestRPMRequirements(t *testing.T) {
	tests := map[string]struct {
		pkgs []rpmdb.PackageInfo
		want map[string][]string
	}{
		"several providers": {
			[]rpmdb.PackageInfo{
				rpmWith("app", []string{"cap()(64bit)", "cap()(64bit)", "absent", "rpmlib(X)"}, nil),
				rpmWith("one", []string{"cap()(64bit)"}, []string{"cap()(64bit)"}),
				rpmWith("two", nil, []string{"cap()(64bit)"}),
			},
			map[string][]string{"app@1-1": {"one@1-1", "two@1-1"}, "one@1-1": {"two@1-1"}},
		},
		"files": {
			[]rpmdb.PackageInfo{
				rpmWith("app", []string{"/usr/bin/tool", "/bin/shell", "/usr/bin/absent"}, nil),
				rpmWith("tool", nil, nil, "/usr/bin/tool"),
				rpmWith("other", nil, nil, "/opt/bin/tool"),
				rpmWith("shell", nil, nil, "/usr/bin/shell"),
			},
			map[string][]string{"app@1-1": {"shell@1-1", "tool@1-1"}},
		},
	}
	for requirement, want := range map[string][]string{
		"(one or two)":                          {"one", "two"},
		"(one >= 1 and absent)":                 {"one"},
		"(one if two)":                          {"one"},
		"(one if absent)":                       nil,
		"(one if absent else two)":              {"two"},
		"(one unless absent)":                   {"one"},
		"(one unless two else three)":           {"three"},
		"(lib(x) < 5 with lib(x) >= 3)":         {"three"},
		"(lib(x) with one)":                     nil,
		"(lib(x) without one)":                  {"three"},
		"(/usr/bin/one or absent)":              {"one"},
		"((one or two) if (three or absent))":   {"one", "two"},
		"(one or two":                           nil,
		"(one maybe two)":                       nil,
		"(one or two) three":                    nil,
		strings.Repeat("(", 1000) + "one" + ")": nil,
	} {
		tt := tests["several providers"]
		tt.pkgs = []rpmdb.PackageInfo{
			rpmWith("app", []string{requirement}, nil),
			rpmWith("one", nil, nil, "/usr/bin/one"),
			rpmWith("two", nil, nil),
			rpmWith("three", nil, []string{"lib(x)"}),
		}
		tt.want = map[string][]string{}
		for _, name := range want {
			tt.want["app@1-1"] = append(tt.want["app@1-1"], name+"@1-1")
		}
		slices.Sort(tt.want["app@1-1"])
		tests[requirement[:min(len(requirement), 40)]] = tt
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			if err := os.MkdirAll(filepath.Join(rootfs, "usr", "bin"), 0o755); err != nil {
				t.Fatal(err)
			}
			symlink(t, "usr/bin", filepath.Join(rootfs, "bin"))
			writeRPMDB(t, rootfs, tt.pkgs...)
			writeFile(t, rootfs, "etc/os-release", "ID=somelinux\nVERSION_ID=1\n", 0o644)
			assertEdges(t, rootfs, tt.want)
			writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
			assertEdges(t, rootfs, tt.want)
		})
	}
}

// Packages that all need and provide the same things would have a number of
// dependencies that is the square of their number.
func TestDependencyLookupsAreLimited(t *testing.T) {
	const count = 20_000
	requirement := "(" + strings.Repeat("x or ", 1000) + "x)"
	var packages []*rpmdb.PackageInfo
	var stanzas []dpkgStanza
	for i := range count {
		name := fmt.Sprint("p", i)
		pkg := rpmWith(name, []string{"x", "/x", requirement}, []string{"x"}, fmt.Sprintf("/%d/x", i))
		packages = append(packages, &pkg)
		stanzas = append(stanzas, dpkgStanza{name: name, id: name, header: map[string][]string{
			"Depends": {"x"}, "Provides": {"x"},
		}})
	}
	for name, resolve := range map[string]func(*dependencyGraph){
		"rpm":  func(graph *dependencyGraph) { graph.addRPM(newRootFilesystem(t.TempDir()), packages) },
		"dpkg": func(graph *dependencyGraph) { graph.addDpkg(stanzas) },
	} {
		graph := newDependencyGraph()
		resolve(graph)
		edges := 0
		for _, dependencies := range graph.edges {
			edges += len(dependencies)
		}
		if graph.lookups >= 0 || edges == 0 || edges > maxDependencyLookups {
			t.Errorf("%s: %d dependencies, %d lookups left", name, edges, graph.lookups)
		}
	}
}

// The directory of many files is long, and was joined to each name before its
// length was checked.
func TestFileOwnersResolveEachDirectoryOnce(t *testing.T) {
	const count = 10_000
	rootfsTarget := t.TempDir()
	writeFile(t, rootfsTarget, "usr/bin/tool", "", 0o755)
	symlink(t, "usr/bin", filepath.Join(rootfsTarget, "bin"))
	needs := rpmWith("needs", []string{"/bin/tool"}, nil)
	owner := rpmWith("owner", nil, nil)
	long := rpmWith("long", nil, nil)
	for range count {
		owner.BaseNames = append(owner.BaseNames, "tool")
		owner.DirIndexes = append(owner.DirIndexes, 0)
		long.BaseNames = append(long.BaseNames, "tool")
		long.DirIndexes = append(long.DirIndexes, 0)
	}
	owner.DirNames = []string{"/usr/bin/"}
	long.DirNames = []string{"/" + strings.Repeat("y", 1<<20)}

	rootfs := newRootFilesystem(rootfsTarget)
	graph := newDependencyGraph()
	graph.addRPM(rootfs, []*rpmdb.PackageInfo{&needs, &owner, &long})
	got := graph.edges[rpmPackageID(&needs)]
	if _, ok := got[rpmPackageID(&owner)]; !ok || len(got) != 1 {
		t.Errorf("unexpected dependencies: %v", graph.edges)
	}
	if used := maxPathLookups - rootfs.lookups; used > 20 {
		t.Errorf("%d path lookups for two directories", used)
	}
}
