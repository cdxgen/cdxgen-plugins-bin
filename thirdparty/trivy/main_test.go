package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
)

func TestExtractInstalledCommandsUsesExecutableBitsForRootfs(t *testing.T) {
	rootfs := t.TempDir()
	execPath := filepath.Join(rootfs, "usr", "bin", "bash")
	nonExecPath := filepath.Join(rootfs, "usr", "bin", "README")
	if err := os.MkdirAll(filepath.Dir(execPath), 0o755); err != nil {
		t.Fatalf("mkdir exec dir: %v", err)
	}
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write exec file: %v", err)
	}
	if err := os.WriteFile(nonExecPath, []byte("docs"), 0o644); err != nil {
		t.Fatalf("write non-exec file: %v", err)
	}

	paths, commands := extractInstalledCommands(rootfs, []string{"/usr/bin/bash", "/usr/bin/README", "/usr/share/doc/bash/README"})
	if len(paths) != 1 || paths[0] != "/usr/bin/bash" {
		t.Fatalf("unexpected command paths: %#v", paths)
	}
	if len(commands) != 1 || commands[0] != "bash" {
		t.Fatalf("unexpected commands: %#v", commands)
	}
}

func TestExtractInstalledCommandsSkipsMissingFiles(t *testing.T) {
	rootfs := t.TempDir()
	paths, commands := extractInstalledCommands(rootfs, []string{"/usr/bin/missing-demo"})
	if len(paths) != 0 {
		t.Fatalf("expected no command paths for missing file, got %#v", paths)
	}
	if len(commands) != 0 {
		t.Fatalf("expected no commands for missing file, got %#v", commands)
	}
}

func TestEnrichReportBOMAddsOSPackageMetadata(t *testing.T) {
	rootfs := t.TempDir()
	execPath := filepath.Join(rootfs, "usr", "bin", "bash")
	docPath := filepath.Join(rootfs, "usr", "share", "doc", "bash", "README")
	statusPath := filepath.Join(rootfs, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(execPath), 0o755); err != nil {
		t.Fatalf("mkdir exec dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(docPath), 0o755); err != nil {
		t.Fatalf("mkdir doc dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(statusPath), 0o755); err != nil {
		t.Fatalf("mkdir status dir: %v", err)
	}
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write exec file: %v", err)
	}
	if err := os.WriteFile(docPath, []byte("docs"), 0o644); err != nil {
		t.Fatalf("write doc file: %v", err)
	}
	if err := os.WriteFile(statusPath, []byte("Package: bash\nVersion: 1:1.0-1\nStatus: install ok installed\nArchitecture: amd64\nMaintainer: Debian Bash Maintainers <bash@example.test>\nSource: bash-src\nProvides: shell-interpreter\n\n"), 0o644); err != nil {
		t.Fatalf("write status file: %v", err)
	}

	report := trivytypes.Report{
		ArtifactName: "rootfs",
		ArtifactType: ftypes.TypeFilesystem,
		Metadata: trivytypes.Metadata{
			OS: &ftypes.OS{Family: ftypes.Debian, Name: "12", Extended: true},
		},
		Results: trivytypes.Results{
			{
				Target: "debian",
				Class:  trivytypes.ClassOSPkg,
				Type:   ftypes.TargetType("deb"),
				Packages: []ftypes.Package{
					{
						ID:             "bash@1:1.0-1",
						Name:           "bash",
						Version:        "1.0",
						InstalledFiles: []string{"/usr/bin/bash", "/usr/share/doc/bash/README"},
					},
				},
			},
		},
	}

	if err := enrichReportBOM(&report, rootfs, targetRootfs, enrichmentOptions{
		includeCapabilities:   true,
		includeInstalledFiles: true,
		includeInstalledCmds:  true,
	}); err != nil {
		t.Fatalf("enrich report bom: %v", err)
	}
	if report.BOM == nil {
		t.Fatal("expected BOM to be generated")
	}

	pkgComponent := findComponentByProperty(report.BOM, core.PropertyPkgID, "bash@1:1.0-1")
	if pkgComponent == nil {
		t.Fatal("expected package component to be present")
	}
	assertHasProperty(t, pkgComponent.Properties, propertyInstalledFileCount, "2")
	assertHasProperty(t, pkgComponent.Properties, propertyInstalledCommandCount, "1")
	assertHasProperty(t, pkgComponent.Properties, propertyCapabilityCount, "1")
	assertHasProperty(t, pkgComponent.Properties, propertyCapability, "shell-interpreter")
	assertHasProperty(t, pkgComponent.Properties, propertyInstalledCommand, "bash")
	assertHasProperty(t, pkgComponent.Properties, propertyInstalledCommandPath, "/usr/bin/bash")
	assertHasProperty(t, pkgComponent.Properties, propertyInstalledFile, "/usr/share/doc/bash/README")
	assertHasProperty(t, pkgComponent.Properties, propertyPackageArchitecture, "amd64")
	assertHasProperty(t, pkgComponent.Properties, propertyPackageSource, "bash-src")
	assertHasProperty(t, pkgComponent.Properties, propertyPackageStatus, "install ok installed")
	if pkgComponent.Supplier != "Debian Bash Maintainers <bash@example.test>" {
		t.Fatalf("unexpected package supplier: %#v", pkgComponent.Supplier)
	}
	assertMissingProperty(t, pkgComponent.Properties, "PackageMaintainer")

	osComponent := findComponentByType(report.BOM, core.TypeOS)
	if osComponent == nil {
		t.Fatal("expected OS component to be present")
	}
	assertHasProperty(t, osComponent.Properties, propertyOSFamily, string(ftypes.Debian))
	assertHasProperty(t, osComponent.Properties, propertyOSName, "12")
	assertHasProperty(t, osComponent.Properties, propertyOSExtended, "true")
}

func TestEnrichReportBOMRetainsTrustMetadataWhenExecutionSignalsAreDisabled(t *testing.T) {
	rootfs := t.TempDir()
	statusPath := filepath.Join(rootfs, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(statusPath), 0o755); err != nil {
		t.Fatalf("mkdir status dir: %v", err)
	}
	if err := os.WriteFile(statusPath, []byte("Package: bash\nVersion: 1.0-1\nStatus: install ok installed\nArchitecture: amd64\nSource: bash-src\n\n"), 0o644); err != nil {
		t.Fatalf("write status file: %v", err)
	}

	report := trivytypes.Report{
		ArtifactName: "rootfs",
		ArtifactType: ftypes.TypeFilesystem,
		Results: trivytypes.Results{{
			Target: "debian",
			Class:  trivytypes.ClassOSPkg,
			Type:   ftypes.TargetType("deb"),
			Packages: []ftypes.Package{{
				ID:      "bash@1.0-1",
				Name:    "bash",
				Version: "1.0",
			}},
		}},
	}

	if err := enrichReportBOM(&report, rootfs, targetRootfs, enrichmentOptions{}); err != nil {
		t.Fatalf("enrich report bom: %v", err)
	}
	pkgComponent := findComponentByProperty(report.BOM, core.PropertyPkgID, "bash@1.0-1")
	if pkgComponent == nil {
		t.Fatal("expected package component to be present")
	}
	assertHasProperty(t, pkgComponent.Properties, propertyPackageArchitecture, "amd64")
	assertHasProperty(t, pkgComponent.Properties, propertyPackageSource, "bash-src")
	assertHasProperty(t, pkgComponent.Properties, propertyPackageStatus, "install ok installed")
}

func TestParseAPKCapabilities(t *testing.T) {
	rootfs := t.TempDir()
	apkDbPath := filepath.Join(rootfs, "lib", "apk", "db", "installed")
	if err := os.MkdirAll(filepath.Dir(apkDbPath), 0o755); err != nil {
		t.Fatalf("mkdir apk db dir: %v", err)
	}
	content := strings.Join([]string{
		"P:busybox",
		"V:1.36.1-r2",
		"p:cmd:sh so:libc.musl-x86_64.so.1 busybox=1.36.1-r2",
		"",
	}, "\n")
	if err := os.WriteFile(apkDbPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write apk db: %v", err)
	}
	capabilities := parseAPKCapabilities(rootfs)
	if got := capabilities["busybox@1.36.1-r2"]; len(got) != 2 || got[0] != "cmd:sh" || got[1] != "so:libc.musl-x86_64.so.1" {
		t.Fatalf("unexpected apk capabilities: %#v", got)
	}
}

func TestParseDPKGCapabilities(t *testing.T) {
	rootfs := t.TempDir()
	statusPath := filepath.Join(rootfs, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(statusPath), 0o755); err != nil {
		t.Fatalf("mkdir status dir: %v", err)
	}
	content := strings.Join([]string{
		"Package: mawk",
		"Version: 1.3.4.20240123-1",
		"Status: install ok installed",
		"Provides: awk, editor | text-editor (>= 1)",
		"",
	}, "\n")
	if err := os.WriteFile(statusPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write status file: %v", err)
	}
	capabilities := parseDPKGCapabilities(rootfs)
	got := capabilities["mawk@1.3.4.20240123-1"]
	if len(got) != 3 || got[0] != "awk" || got[1] != "editor" || got[2] != "text-editor" {
		t.Fatalf("unexpected dpkg capabilities: %#v", got)
	}
}

func TestParseDPKGPackageTrust(t *testing.T) {
	rootfs := t.TempDir()
	statusPath := filepath.Join(rootfs, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(statusPath), 0o755); err != nil {
		t.Fatalf("mkdir status dir: %v", err)
	}
	content := strings.Join([]string{
		"Package: mawk",
		"Version: 1.3.4.20240123-1",
		"Status: install ok installed",
		"Architecture: amd64",
		"Maintainer: Debian QA Group <packages@example.test>",
		"Origin: Debian",
		"Source: mawk-src",
		"",
	}, "\n")
	if err := os.WriteFile(statusPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write status file: %v", err)
	}
	trustMetadata := parseDPKGPackageTrust(rootfs)["mawk@1.3.4.20240123-1"]
	if trustMetadata.architecture != "amd64" || trustMetadata.maintainer != "Debian QA Group <packages@example.test>" || trustMetadata.origin != "Debian" || trustMetadata.source != "mawk-src" || trustMetadata.status != "install ok installed" {
		t.Fatalf("unexpected dpkg trust metadata: %#v", trustMetadata)
	}
}

func TestApplyCDXGenDefaultsAddsSeparateSkipFilePatterns(t *testing.T) {
	var opts flag.Options
	applyCDXGenDefaults(&opts)
	if len(opts.PkgTypes) != 2 || opts.PkgTypes[0] != trivytypes.PkgTypeOS || opts.PkgTypes[1] != trivytypes.PkgTypeLibrary {
		t.Fatalf("unexpected package types: %#v", opts.PkgTypes)
	}
	want := []string{"**/*.jar", "**/*.war", "**/*.par", "**/*.ear"}
	if len(opts.SkipFiles) != len(want) {
		t.Fatalf("unexpected skip files: %#v", opts.SkipFiles)
	}
	for i, pattern := range want {
		if opts.SkipFiles[i] != pattern {
			t.Fatalf("unexpected skip file pattern at index %d: %#v", i, opts.SkipFiles)
		}
	}
}

func TestDisabledLanguageAnalyzersRetainsOnlyGoAnalyzers(t *testing.T) {
	disabled := cdxgenDisabledLanguageAnalyzers()
	if slices.Contains(disabled, analyzer.TypeGoBinary) {
		t.Fatalf("expected gobinary analyzer to remain enabled: %#v", disabled)
	}
	if slices.Contains(disabled, analyzer.TypeGoMod) {
		t.Fatalf("expected gomod analyzer to remain enabled: %#v", disabled)
	}
	if !slices.Contains(disabled, analyzer.TypeNpmPkgLock) {
		t.Fatalf("expected non-Go language analyzers to be disabled: %#v", disabled)
	}
	if !slices.Contains(disabled, analyzer.TypeJar) {
		t.Fatalf("expected jar analyzer to stay disabled: %#v", disabled)
	}
	if !slices.Contains(disabled, analyzer.TypeSBOM) {
		t.Fatalf("expected embedded sbom analyzer to stay disabled: %#v", disabled)
	}
}

func TestParseAPKPackageTrust(t *testing.T) {
	rootfs := t.TempDir()
	apkDbPath := filepath.Join(rootfs, "lib", "apk", "db", "installed")
	if err := os.MkdirAll(filepath.Dir(apkDbPath), 0o755); err != nil {
		t.Fatalf("mkdir apk db dir: %v", err)
	}
	content := strings.Join([]string{
		"P:busybox",
		"V:1.36.1-r2",
		"A:x86_64",
		"m:Busybox Maintainers <busybox@example.test>",
		"o:busybox",
		"S:busybox-src",
		"s:trusted",
		"",
	}, "\n")
	if err := os.WriteFile(apkDbPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write apk db: %v", err)
	}
	trustMetadata := parseAPKPackageTrust(rootfs)["busybox@1.36.1-r2"]
	if trustMetadata.architecture != "x86_64" || trustMetadata.maintainer != "Busybox Maintainers <busybox@example.test>" || trustMetadata.origin != "busybox" || trustMetadata.source != "busybox-src" || trustMetadata.status != "trusted" {
		t.Fatalf("unexpected apk trust metadata: %#v", trustMetadata)
	}
}

func TestEnrichReportBOMMarksRPMGhostFiles(t *testing.T) {
	rootfs := t.TempDir()
	writeRPMDB(t, rootfs,
		rpmdb.PackageInfo{
			Name: "glibc", Version: "2.42", Release: "4.fc43", Arch: "x86_64", Vendor: "Fedora Project",
			DirNames:   []string{"/etc/", "/usr/lib64/"},
			DirIndexes: []int32{0, 0, 0, 1},
			BaseNames:  []string{"ld.so.cache", "gai.conf", "ld.so.conf", "libc.so.6"},
			FileFlags: []int32{
				rpmdb.RPMFILE_GHOST,
				rpmdb.RPMFILE_CONFIG | rpmdb.RPMFILE_GHOST,
				rpmdb.RPMFILE_CONFIG | rpmdb.RPMFILE_NOREPLACE,
				0,
			},
		},
		rpmdb.PackageInfo{
			Name: "agent", Version: "1.0", Release: "1", Arch: "x86_64", Vendor: "Example Corp",
			DirNames:   []string{"/var/log/"},
			DirIndexes: []int32{0},
			BaseNames:  []string{"agent.log"},
			FileFlags:  []int32{rpmdb.RPMFILE_GHOST},
		},
	)
	installedFiles := []string{"/etc/gai.conf", "/etc/ld.so.cache", "/etc/ld.so.conf", "/usr/lib64/libc.so.6"}

	for _, tt := range []struct {
		name           string
		opts           enrichmentOptions
		installedFiles []string
		ghostFiles     []string
		count          string
	}{
		{
			name:           "with installed files",
			opts:           enrichmentOptions{includeInstalledFiles: true},
			installedFiles: installedFiles,
			ghostFiles:     []string{"/etc/gai.conf", "/etc/ld.so.cache"},
			count:          "4",
		},
		{name: "without installed files", count: "0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := trivytypes.Report{
				ArtifactName: "rootfs",
				ArtifactType: ftypes.TypeFilesystem,
				Results: trivytypes.Results{{
					Target: "fedora",
					Class:  trivytypes.ClassOSPkg,
					Type:   ftypes.Fedora,
					Packages: []ftypes.Package{
						{ID: "glibc@2.42-4.fc43.x86_64", Name: "glibc", Version: "2.42", InstalledFiles: installedFiles},
						// Trivy leaves the file list of a third-party package empty.
						{ID: "agent@1.0-1.x86_64", Name: "agent", Version: "1.0"},
					},
				}},
			}
			if err := enrichReportBOM(&report, rootfs, targetRootfs, tt.opts); err != nil {
				t.Fatalf("enrich report bom: %v", err)
			}

			glibc := findComponentByProperty(report.BOM, core.PropertyPkgID, "glibc@2.42-4.fc43.x86_64")
			if glibc == nil {
				t.Fatal("expected glibc component to be present")
			}
			if got := propertyValues(glibc.Properties, propertyInstalledFile); !slices.Equal(got, tt.installedFiles) {
				t.Errorf("unexpected installed files: %#v", got)
			}
			if got := propertyValues(glibc.Properties, propertyGhostInstalledFile); !slices.Equal(got, tt.ghostFiles) {
				t.Errorf("unexpected ghost files: %#v", got)
			}
			assertHasProperty(t, glibc.Properties, propertyInstalledFileCount, tt.count)

			agent := findComponentByProperty(report.BOM, core.PropertyPkgID, "agent@1.0-1.x86_64")
			if agent == nil {
				t.Fatal("expected agent component to be present")
			}
			assertHasProperty(t, agent.Properties, propertyPackageVendor, "Example Corp")
			assertMissingProperty(t, agent.Properties, propertyGhostInstalledFile)
		})
	}
}

func TestParseRPMPackageTrustKeepsPackagesWithInvalidFileLists(t *testing.T) {
	rootfs := t.TempDir()
	writeRPMDB(t, rootfs, rpmdb.PackageInfo{
		Name: "broken", Version: "1.0", Release: "1", Arch: "noarch", Vendor: "Fedora Project",
		DirNames:   []string{"/etc/"},
		DirIndexes: []int32{0, 7},
		BaseNames:  []string{"first", "second"},
		FileFlags:  []int32{rpmdb.RPMFILE_GHOST, rpmdb.RPMFILE_GHOST},
	})

	trust, ok := parseRPMPackageTrust(rootfs)["broken@1.0-1.noarch"]
	if !ok || trust.architecture != "noarch" || trust.vendor != "Fedora Project" {
		t.Fatalf("unexpected rpm trust metadata: %#v", trust)
	}
	if len(trust.ghostInstalledFiles) != 0 {
		t.Fatalf("unexpected ghost files: %#v", trust.ghostInstalledFiles)
	}
}

// writeRPMDB writes an sqlite rpm database that holds the given packages.
func writeRPMDB(t *testing.T, rootfs string, pkgs ...rpmdb.PackageInfo) {
	t.Helper()
	dbPath := filepath.Join(rootfs, "usr", "lib", "sysimage", "rpm", "rpmdb.sqlite")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatalf("mkdir rpm db dir: %v", err)
	}
	// Two b-tree leaves of the largest page size hold the schema and the rows.
	const pageSize = 65536
	page := func(start int, records ...[]byte) []byte {
		data := make([]byte, pageSize)
		data[start] = 0x0d
		binary.BigEndian.PutUint16(data[start+3:], uint16(len(records)))
		end := pageSize
		for i, record := range records {
			cell := slices.Concat(sqliteVarint(len(record)), sqliteVarint(i+1), record)
			end -= len(cell)
			copy(data[end:], cell)
			binary.BigEndian.PutUint16(data[start+8+2*i:], uint16(end))
		}
		return data
	}
	text := func(value string) (int, []byte) { return 13 + 2*len(value), []byte(value) }
	record := func(types []int, values ...[]byte) []byte {
		var header []byte
		for _, t := range types {
			header = append(header, sqliteVarint(t)...)
		}
		return slices.Concat([]byte{byte(len(header) + 1)}, header, bytes.Join(values, nil))
	}

	table, tableValue := text("table")
	name, nameValue := text("Packages")
	statement, statementValue := text("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
	schema := page(100, record([]int{table, name, name, 1, statement},
		tableValue, nameValue, nameValue, []byte{2}, statementValue))
	copy(schema, "SQLite format 3\x00\x00\x01") // the page size 65536 is stored as 1
	var rows [][]byte
	for _, pkg := range pkgs {
		header := rpmHeader(pkg)
		rows = append(rows, record([]int{0, 12 + 2*len(header)}, header))
	}
	if err := os.WriteFile(dbPath, append(schema, page(0, rows...)...), 0o644); err != nil {
		t.Fatalf("write rpm db: %v", err)
	}
}

// sqliteVarint encodes an integer below 1<<21 as SQLite does.
func sqliteVarint(v int) []byte {
	encoded := []byte{byte(v>>14) | 0x80, byte(v>>7) | 0x80, byte(v & 0x7f)}
	switch {
	case v < 1<<7:
		return encoded[2:]
	case v < 1<<14:
		return encoded[1:]
	}
	return encoded
}

// rpmHeader encodes a package as an rpm header: the number of index entries,
// the length of the data, the index entries and the data, all big-endian. The
// integer arrays come first so that they are aligned without padding.
func rpmHeader(pkg rpmdb.PackageInfo) []byte {
	var index, data bytes.Buffer
	entries := uint32(0)
	add := func(tag, dataType uint32, count int, value []byte) {
		for _, field := range []uint32{tag, dataType, uint32(data.Len()), uint32(count)} {
			index.Write(binary.BigEndian.AppendUint32(nil, field))
		}
		data.Write(value)
		entries++
	}
	addInts := func(tag uint32, values []int32) {
		var encoded []byte
		for _, value := range values {
			encoded = binary.BigEndian.AppendUint32(encoded, uint32(value))
		}
		add(tag, rpmdb.RPM_INT32_TYPE, len(values), encoded)
	}
	addStrings := func(tag, dataType uint32, values ...string) {
		add(tag, dataType, len(values), []byte(strings.Join(values, "\x00")+"\x00"))
	}

	addInts(rpmdb.RPMTAG_FILEFLAGS, pkg.FileFlags)
	addInts(rpmdb.RPMTAG_DIRINDEXES, pkg.DirIndexes)
	addStrings(rpmdb.RPMTAG_BASENAMES, rpmdb.RPM_STRING_ARRAY_TYPE, pkg.BaseNames...)
	addStrings(rpmdb.RPMTAG_DIRNAMES, rpmdb.RPM_STRING_ARRAY_TYPE, pkg.DirNames...)
	addStrings(rpmdb.RPMTAG_NAME, rpmdb.RPM_STRING_TYPE, pkg.Name)
	addStrings(rpmdb.RPMTAG_VERSION, rpmdb.RPM_STRING_TYPE, pkg.Version)
	addStrings(rpmdb.RPMTAG_RELEASE, rpmdb.RPM_STRING_TYPE, pkg.Release)
	addStrings(rpmdb.RPMTAG_ARCH, rpmdb.RPM_STRING_TYPE, pkg.Arch)
	addStrings(rpmdb.RPMTAG_VENDOR, rpmdb.RPM_STRING_TYPE, pkg.Vendor)

	header := binary.BigEndian.AppendUint32(nil, entries)
	header = binary.BigEndian.AppendUint32(header, uint32(data.Len()))
	header = append(header, index.Bytes()...)
	return append(header, data.Bytes()...)
}

func propertyValues(properties core.Properties, name string) []string {
	var values []string
	for _, property := range properties {
		if property.Name == name {
			values = append(values, property.Value)
		}
	}
	return values
}

func findComponentByProperty(bom *core.BOM, name, value string) *core.Component {
	for _, component := range bom.Components() {
		for _, property := range component.Properties {
			if property.Name == name && property.Value == value {
				return component
			}
		}
	}
	return nil
}

func findComponentByType(bom *core.BOM, componentType core.ComponentType) *core.Component {
	for _, component := range bom.Components() {
		if component.Type == componentType {
			return component
		}
	}
	return nil
}

func assertHasProperty(t *testing.T, properties core.Properties, name, value string) {
	t.Helper()
	for _, property := range properties {
		if property.Name == name && property.Value == value {
			return
		}
	}
	t.Fatalf("missing property %s=%s in %#v", name, value, properties)
}

func assertMissingProperty(t *testing.T, properties core.Properties, name string) {
	t.Helper()
	for _, property := range properties {
		if property.Name == name {
			t.Fatalf("unexpected property %s in %#v", name, properties)
		}
	}
}
