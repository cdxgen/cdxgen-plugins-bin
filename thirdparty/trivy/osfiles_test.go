package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
)

var allEnrichment = enrichmentOptions{
	includeCapabilities:   true,
	includeInstalledFiles: true,
	includeInstalledCmds:  true,
}

func writeFile(t *testing.T, rootfs, name, content string, mode os.FileMode) {
	t.Helper()
	hostPath := filepath.Join(rootfs, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostPath, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, hostPath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, hostPath); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}
}

// enrich runs the enrichment for packages as Trivy reports them and returns the
// properties of each by package ID.
func enrich(t *testing.T, rootfs string, family ftypes.OSType, pkgs ...ftypes.Package) map[string]core.Properties {
	t.Helper()
	report := trivytypes.Report{
		ArtifactName: "rootfs",
		ArtifactType: ftypes.TypeFilesystem,
		Results: trivytypes.Results{{
			Target: string(family), Class: trivytypes.ClassOSPkg, Type: ftypes.TargetType(family), Packages: pkgs,
		}},
	}
	if err := enrichReportBOM(&report, rootfs, targetRootfs, allEnrichment); err != nil {
		t.Fatalf("enrich report bom: %v", err)
	}
	properties := make(map[string]core.Properties)
	for _, pkg := range pkgs {
		component := findComponentByProperty(report.BOM, core.PropertyPkgID, pkg.ID)
		if component == nil {
			t.Fatalf("no component for %s", pkg.ID)
		}
		properties[pkg.ID] = component.Properties
	}
	return properties
}

func assertValues(t *testing.T, properties core.Properties, name string, want ...string) {
	t.Helper()
	if got := propertyValues(properties, name); !slices.Equal(got, want) {
		t.Errorf("unexpected %s: got %q, want %q", name, got, want)
	}
}

func TestEnrichReportBOMListsRPMFilesOfUnknownVendors(t *testing.T) {
	rootfs := t.TempDir()
	writeFile(t, rootfs, "usr/bin/tool", "#!/bin/sh\n", 0o755)
	// /bin is a link, as on a merged /usr.
	symlink(t, "usr/bin", filepath.Join(rootfs, "bin"))
	writeRPMDB(t, rootfs,
		rpmdb.PackageInfo{
			Name: "tool", Version: "1.0", Release: "1.mga9", Arch: "x86_64", Vendor: "Mageia.Org",
			DirNames:   []string{"/bin/", "/var/log/"},
			DirIndexes: []int32{0, 1},
			BaseNames:  []string{"tool", "tool.log"},
			FileFlags:  []int32{0, rpmdb.RPMFILE_GHOST},
			Provides:   []string{"tool", "tool(x86-64)", "rpmlib(X)"},
		},
		rpmdb.PackageInfo{
			Name: "known", Version: "1.0", Release: "1", Arch: "x86_64", Vendor: "Fedora Project",
			DirNames:   []string{"/etc/"},
			DirIndexes: []int32{0, 0},
			BaseNames:  []string{"known.conf", "unlisted.conf"},
			FileFlags:  []int32{0, 0},
		},
	)

	properties := enrich(t, rootfs, "none",
		ftypes.Package{ID: "tool@1.0-1.mga9.x86_64", Name: "tool", Version: "1.0"},
		ftypes.Package{ID: "known@1.0-1.x86_64", Name: "known", Version: "1.0", InstalledFiles: []string{"/etc/known.conf"}},
	)

	tool := properties["tool@1.0-1.mga9.x86_64"]
	assertValues(t, tool, propertyInstalledFile, "/bin/tool", "/var/log/tool.log")
	assertValues(t, tool, propertyInstalledFileCount, "2")
	assertValues(t, tool, propertyGhostInstalledFile, "/var/log/tool.log")
	assertValues(t, tool, propertyInstalledCommand, "tool")
	assertValues(t, tool, propertyInstalledCommandPath, "/bin/tool")
	assertValues(t, tool, propertyCapability, "tool(x86-64)")
	assertValues(t, tool, propertyPackageArchitecture, "x86_64")
	// The files Trivy lists are used as they are.
	assertValues(t, properties["known@1.0-1.x86_64"], propertyInstalledFile, "/etc/known.conf")
}

func TestEnrichReportBOMKeepsFilesOfArchitecturesApart(t *testing.T) {
	rootfs := t.TempDir()
	pkg := func(arch, dir string) rpmdb.PackageInfo {
		return rpmdb.PackageInfo{
			Name: "zlib", Version: "1.2.11", Release: "40.el9", Arch: arch, Vendor: "AlmaLinux",
			DirNames: []string{dir}, DirIndexes: []int32{0}, BaseNames: []string{"libz.so.1"}, FileFlags: []int32{0},
		}
	}
	writeRPMDB(t, rootfs, pkg("x86_64", "/usr/lib64/"), pkg("i686", "/usr/lib/"))

	// Trivy gives both packages the files of the first one.
	files := []string{"/usr/lib64/libz.so.1"}
	properties := enrich(t, rootfs, ftypes.Alma,
		ftypes.Package{ID: "zlib@1.2.11-40.el9.x86_64", Name: "zlib", Version: "1.2.11", Release: "40.el9", InstalledFiles: files},
		ftypes.Package{ID: "zlib@1.2.11-40.el9.i686", Name: "zlib", Version: "1.2.11", Release: "40.el9", InstalledFiles: files},
	)
	assertValues(t, properties["zlib@1.2.11-40.el9.x86_64"], propertyInstalledFile, "/usr/lib64/libz.so.1")
	assertValues(t, properties["zlib@1.2.11-40.el9.i686"], propertyInstalledFile, "/usr/lib/libz.so.1")
}

func TestParseRPMDatabasesReadsEveryDatabase(t *testing.T) {
	rootfs := t.TempDir()
	pkg := func(name string) rpmdb.PackageInfo {
		return rpmdb.PackageInfo{
			Name: name, Version: "1", Release: "1", Arch: "noarch", Vendor: "Example",
			DirNames: []string{"/opt/"}, DirIndexes: []int32{0}, BaseNames: []string{name}, FileFlags: []int32{0},
		}
	}
	writeRPMDBAt(t, filepath.Join(rootfs, "usr", "lib", "sysimage", "rpm", "rpmdb.sqlite"), pkg("first"), pkg("both"))
	writeRPMDBAt(t, filepath.Join(rootfs, "var", "lib", "rpm", "rpmdb.sqlite"), pkg("second"), pkg("both"))

	needFiles := map[string]struct{}{"first@1-1.noarch": {}, "second@1-1.noarch": {}}
	packages := parseRPMDatabases(readRPMDatabases(rootfs), enrichmentOptions{}, needFiles)
	if len(packages) != 3 {
		t.Fatalf("unexpected packages: %#v", packages)
	}
	for _, name := range []string{"first", "second"} {
		if got := packages[name+"@1-1.noarch"].installedFiles; !slices.Equal(got, []string{"/opt/" + name}) {
			t.Errorf("unexpected files of %s: %q", name, got)
		}
	}
	if got := packages["both@1-1.noarch"].installedFiles; got != nil {
		t.Errorf("files listed for a package that does not need them: %q", got)
	}
}

func TestParseRPMDatabasesNamesUnreadableDatabase(t *testing.T) {
	rootfs := t.TempDir()
	const unreadable = "usr/lib/sysimage/rpm/rpmdb.sqlite"
	writeFile(t, rootfs, unreadable, "not a database", 0o644)
	writeRPMDBAt(t, filepath.Join(rootfs, "var", "lib", "rpm", "rpmdb.sqlite"), testRPM("kept"))

	var output bytes.Buffer
	previous := slog.Default()
	log.SetDefault(log.New(log.NewHandler(&output, &log.Options{})))
	defer slog.SetDefault(previous)
	if packages := parseRPMDatabases(readRPMDatabases(rootfs), allEnrichment, nil); len(packages) != 1 {
		t.Errorf("unexpected packages: %#v", packages)
	}
	if got := output.String(); !strings.Contains(got, "could not be read") || strings.Count(got, unreadable) != 1 {
		t.Errorf("the unreadable database is not named once: %q", got)
	}
}

func TestParseRPMDatabasesKeepsPackagesWithInvalidFileLists(t *testing.T) {
	for name, pkg := range map[string]rpmdb.PackageInfo{
		"directory index too large": {DirNames: []string{"/etc/"}, DirIndexes: []int32{0, 7}, BaseNames: []string{"first", "second"}},
		"directory index negative":  {DirNames: []string{"/etc/"}, DirIndexes: []int32{0, -1}, BaseNames: []string{"first", "second"}},
		"missing directory index":   {DirNames: []string{"/etc/"}, DirIndexes: []int32{0}, BaseNames: []string{"first", "second"}},
	} {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			pkg.Name, pkg.Version, pkg.Release, pkg.Arch, pkg.Vendor = "broken", "1.0", "1", "noarch", "Example"
			pkg.FileFlags = []int32{rpmdb.RPMFILE_GHOST, rpmdb.RPMFILE_GHOST}
			writeRPMDB(t, rootfs, pkg)
			const pkgID = "broken@1.0-1.noarch"
			got, ok := parseRPMDatabases(readRPMDatabases(rootfs), allEnrichment, map[string]struct{}{pkgID: {}})[pkgID]
			if !ok || got.architecture != "noarch" || got.vendor != "Example" {
				t.Fatalf("unexpected metadata: %#v", got)
			}
			if got.installedFiles != nil || got.ghostInstalledFiles != nil {
				t.Fatalf("unexpected files: %#v", got)
			}
		})
	}
}

func TestRPMPackageFilesStaysWithinBounds(t *testing.T) {
	pkg := &rpmdb.PackageInfo{
		Name:       "bomb",
		DirNames:   []string{"/a/", "/" + strings.Repeat("b", maxListedPathLength) + "/"},
		DirIndexes: []int32{0, 1, 0},
		BaseNames:  []string{"x", "y", "z"},
	}
	files, _ := rpmPackageFiles(pkg, true, newFileListBudget())
	if !slices.Equal(files, []string{"/a/x", "/a/z"}) {
		t.Errorf("unexpected files: %d", len(files))
	}
	for _, budget := range []*fileListBudget{{files: 1, pathBytes: 100}, {files: 10, pathBytes: 7}} {
		if files, _ := rpmPackageFiles(pkg, true, budget); files != nil {
			t.Errorf("a partial file list is reported: %q", files)
		}
	}
}

func TestEnrichReportBOMListsDPKGFilesOfThirdParties(t *testing.T) {
	rootfs := t.TempDir()
	writeFile(t, rootfs, "var/lib/dpkg/status", strings.Join([]string{
		"Package: sums\nVersion: 5:1.0-1\nStatus: install ok installed\nArchitecture: amd64\n",
		"Package: list\nVersion: 1.0-1\nStatus: install ok installed\nArchitecture: amd64\n",
		"Package: ../../../../outside\nVersion: 1.0\nStatus: install ok installed\nArchitecture: amd64\n",
		"Package: known\nVersion: 1.0\nStatus: install ok installed\nArchitecture: amd64\n",
	}, "\n"), 0o644)
	writeFile(t, rootfs, "var/lib/dpkg/info/sums.md5sums", "0123  usr/bin/sums\n4567  usr/share/doc/sums/a b\n", 0o644)
	writeFile(t, rootfs, "var/lib/dpkg/info/sums.list", "/.\n/usr\n/etc/sums.conf\n", 0o644)
	writeFile(t, rootfs, "var/lib/dpkg/info/list:amd64.md5sums", "", 0o644)
	writeFile(t, rootfs, "var/lib/dpkg/info/list:amd64.list",
		"/.\n/lib\n/lib/list\n/lib/list/empty\n/lib/list/file\n/lib/list/link\n/etc/list.conf\n", 0o644)
	writeFile(t, rootfs, "var/lib/dpkg/info/known.list", "/etc/known.conf\n", 0o644)
	writeFile(t, rootfs, "usr/bin/sums", "#!/bin/sh\n", 0o755)
	writeFile(t, rootfs, "usr/lib/list/file", "", 0o644)
	if err := os.Mkdir(filepath.Join(rootfs, "usr", "lib", "list", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, "usr/lib", filepath.Join(rootfs, "lib"))
	symlink(t, "empty", filepath.Join(rootfs, "usr", "lib", "list", "link"))

	properties := enrich(t, rootfs, ftypes.Debian,
		ftypes.Package{ID: "sums@5:1.0-1", Name: "sums", Version: "1.0"},
		ftypes.Package{ID: "list@1.0-1", Name: "list", Version: "1.0"},
		ftypes.Package{ID: "../../../../outside@1.0", Name: "../../../../outside", Version: "1.0"},
		ftypes.Package{ID: "known@1.0", Name: "known", Version: "1.0", InstalledFiles: []string{"/usr/bin/known"}},
	)
	assertValues(t, properties["sums@5:1.0-1"], propertyInstalledFile, "/usr/bin/sums", "/usr/share/doc/sums/a b")
	assertValues(t, properties["sums@5:1.0-1"], propertyInstalledCommand, "sums")
	assertValues(t, properties["list@1.0-1"], propertyInstalledFile, "/etc/list.conf", "/lib/list/file", "/lib/list/link")
	assertValues(t, properties["../../../../outside@1.0"], propertyInstalledFile)
	assertValues(t, properties["known@1.0"], propertyInstalledFile, "/usr/bin/known")
}

func TestAPKMetadataReadsEveryDatabase(t *testing.T) {
	rootfs := t.TempDir()
	writeFile(t, rootfs, "lib/apk/db/installed", "P:first\nV:1-r0\nA:x86_64\np:cmd:first\n\n", 0o644)
	writeFile(t, rootfs, "var/lib/apk/db/installed", "P:second\nV:2-r0\nA:aarch64\np:cmd:second\n\n", 0o644)
	metadata := collectPackageMetadata(readPackageDatabases(rootfs), allEnrichment, nil)
	for pkgID, want := range map[string][2]string{"first@1-r0": {"x86_64", "cmd:first"}, "second@2-r0": {"aarch64", "cmd:second"}} {
		got := metadata[pkgID]
		if got.architecture != want[0] || !slices.Equal(got.capabilities, want[1:]) {
			t.Errorf("unexpected metadata of %s: %#v", pkgID, got)
		}
	}
}

func TestReadRegularFileDoesNotFollowLinks(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, outside, "dpkg/status", "host", 0o644)
	rootfs := t.TempDir()
	writeFile(t, rootfs, "usr/lib/data", "rootfs", 0o644)
	symlink(t, filepath.Join(outside, "dpkg"), filepath.Join(rootfs, "var", "lib", "dpkg"))
	symlink(t, filepath.Join(outside, "dpkg", "status"), filepath.Join(rootfs, "status"))

	if data, ok := readRegularFile(rootfs, "usr/lib/data"); !ok || string(data) != "rootfs" {
		t.Errorf("unexpected content: %q", data)
	}
	names := []string{"var/lib/dpkg/status", "status", "usr/lib", "missing", "../" + filepath.Base(outside) + "/dpkg/status"}
	if runtime.GOOS != "windows" {
		names = append(names, "/etc/hosts")
	}
	for _, name := range names {
		if data, ok := readRegularFile(rootfs, name); ok {
			t.Errorf("%s is read: %q", name, data)
		}
	}
}

func TestPathsStayInTheRootFilesystem(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, outside, "host", "", 0o755)
	rootfs := t.TempDir()
	writeFile(t, rootfs, "usr/bin/tool", "", 0o755)
	writeFile(t, rootfs, "usr/share/data", "", 0o644)
	for link, target := range map[string]string{
		"bin":                   "usr/bin",
		"usr/bin/absolute":      "/etc/alternatives/tool",
		"etc/alternatives/tool": "/bin/tool",
		"usr/bin/relative":      "../share/../bin/tool",
		"usr/bin/above":         "../../../../../usr/bin/tool",
		"usr/bin/host":          filepath.ToSlash(outside) + "/host",
		"usr/bin/up":            "../../../" + filepath.Base(outside) + "/host",
		"usr/bin/loop":          "loop",
		"usr/bin/missing":       "/bin/none",
		"usr/bin/through-file":  "/usr/share/data/tool",
		"usr/root":              "/",
	} {
		symlink(t, target, filepath.Join(rootfs, filepath.FromSlash(link)))
	}
	shared := newRootFilesystem(rootfs)
	for name, want := range map[string]bool{
		"/usr/bin/tool":          true,
		"/bin/tool":              true,
		"/usr/bin/absolute":      true,
		"/usr/bin/relative":      true,
		"/usr/bin/above":         true,
		"/usr/root/bin/tool":     true,
		"/../usr/bin/tool":       true,
		"/usr/bin/host":          false,
		"/usr/bin/up":            false,
		"/usr/bin/loop":          false,
		"/usr/bin/missing":       false,
		"/usr/bin/through-file":  false,
		"/usr/bin/tool/..":       false,
		"/usr/share/../bin":      false,
		"/usr/share/data":        false,
		"/usr/root":              false,
		"/usr/bin/absolute/tool": false,
	} {
		if got := newRootFilesystem(rootfs).isExecutable(name); got != want {
			t.Errorf("%s: executable = %v, want %v", name, got, want)
		}
		// What is remembered from other paths must not change the answer.
		if got := shared.isExecutable(name); got != want {
			t.Errorf("%s after other paths: executable = %v, want %v", name, got, want)
		}
	}
	if _, info, err := newRootFilesystem(rootfs).stat("/bin/absolute", false); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link itself is not described: %v, %v", info, err)
	}
}

func TestEnrichReportBOMJoinsDPKGArchitectures(t *testing.T) {
	rootfs := t.TempDir()
	stanza := func(name, arch, status string) string {
		return "Package: " + name + "\nVersion: 1.0-1\nStatus: " + status + "\nArchitecture: " + arch + "\n"
	}
	writeFile(t, rootfs, "var/lib/dpkg/status", strings.Join([]string{
		stanza("both", "amd64", "install ok installed"),
		stanza("both", "arm64", "install ok installed"),
		stanza("removed", "arm64", "install ok installed"),
		stanza("removed", "amd64", "deinstall ok config-files"),
	}, "\n"), 0o644)
	for _, arch := range []string{"amd64", "arm64"} {
		for _, name := range []string{"both", "removed"} {
			writeFile(t, rootfs, "var/lib/dpkg/info/"+name+":"+arch+".md5sums",
				"0123  usr/lib/"+arch+"/"+name+".so\n4567  usr/share/doc/"+name+"/copyright\n", 0o644)
		}
	}
	properties := enrich(t, rootfs, ftypes.Debian,
		ftypes.Package{ID: "both@1.0-1", Name: "both", Version: "1.0", InstalledFiles: []string{"/usr/lib/arm64/both.so", "/usr/share/doc/both/copyright"}},
		ftypes.Package{ID: "removed@1.0-1", Name: "removed", Version: "1.0", InstalledFiles: []string{"/usr/lib/arm64/removed.so"}},
	)
	assertValues(t, properties["both@1.0-1"], propertyInstalledFile, "/usr/lib/amd64/both.so", "/usr/lib/arm64/both.so", "/usr/share/doc/both/copyright")
	assertValues(t, properties["both@1.0-1"], propertyPackageArchitecture, "arm64")
	assertValues(t, properties["removed@1.0-1"], propertyInstalledFile, "/usr/lib/arm64/removed.so")
	assertValues(t, properties["removed@1.0-1"], propertyPackageArchitecture, "arm64")
	assertValues(t, properties["removed@1.0-1"], propertyPackageStatus, "install ok installed")
}

func TestDPKGStatusDirectoryIsNotALink(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, outside, "host", "Package: host\nVersion: 1\n", 0o644)
	rootfs := t.TempDir()
	symlink(t, outside, filepath.Join(rootfs, "var", "lib", "dpkg", "status.d"))
	if got := dpkgStatusPaths(rootfs); !slices.Equal(got, []string{"var/lib/dpkg/status"}) {
		t.Errorf("unexpected status files: %q", got)
	}
}
