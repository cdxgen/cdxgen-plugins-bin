package main

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
	"github.com/package-url/packageurl-go"
)

func analysisInput(filePath, content string) analyzer.AnalysisInput {
	return analyzer.AnalysisInput{
		FilePath: filePath,
		Content:  strings.NewReader(content),
	}
}

const apk3InstalledDBFixture = `C:Q1ZsZhf8Z2Wia3nVtv4nnCaAvFcnU=
P:musl
V:1.2.5-r10
A:aarch64
L:MIT
o:musl
m:BellSoft <info@bell-sw.com>
p:so:libc.musl-aarch64.so.1=1
F:lib
R:libc.musl-aarch64.so.1

P:busybox
V:1.38.0-r2
A:aarch64
L:GPL-2.0-only
o:busybox
D:so:libc.musl-aarch64.so.1 !busybox-extras
p:cmd:sh
F:bin
R:busybox
`

func TestAPK3AnalyzerResolvesFuzzyVersionRequirement(t *testing.T) {
	db := strings.Replace(apk3InstalledDBFixture, "D:so:libc.musl-aarch64.so.1 ", "D:musl~1.2 ", 1)
	result, err := apk3PkgAnalyzer{}.Analyze(context.Background(), analysisInput(apk3InstalledDatabasePath, db))
	if err != nil {
		t.Fatalf("analyze apk3 db: %v", err)
	}
	for _, pkg := range result.PackageInfos[0].Packages {
		if pkg.Name == "busybox" && !slices.Equal(pkg.DependsOn, []string{"musl@1.2.5-r10"}) {
			t.Fatalf("unexpected busybox dependencies: %#v", pkg.DependsOn)
		}
	}
}

func TestAPK3AnalyzerParsesApkToolsThreeDatabase(t *testing.T) {
	result, err := apk3PkgAnalyzer{}.Analyze(context.Background(), analysisInput(apk3InstalledDatabasePath, apk3InstalledDBFixture))
	if err != nil {
		t.Fatalf("analyze apk3 db: %v", err)
	}
	if len(result.PackageInfos) != 1 {
		t.Fatalf("unexpected package infos: %#v", result.PackageInfos)
	}
	if got := result.PackageInfos[0].FilePath; got != apk3InstalledDatabasePath {
		t.Fatalf("unexpected file path: %s", got)
	}
	pkgs := result.PackageInfos[0].Packages
	if len(pkgs) != 2 {
		t.Fatalf("unexpected packages: %#v", pkgs)
	}

	musl := pkgs[0]
	if musl.ID != "musl@1.2.5-r10" || musl.Name != "musl" || musl.Version != "1.2.5-r10" {
		t.Fatalf("unexpected musl identity: %#v", musl)
	}
	if musl.Arch != "aarch64" || musl.SrcName != "musl" || musl.SrcVersion != "1.2.5-r10" {
		t.Fatalf("unexpected musl metadata: %#v", musl)
	}
	if musl.Maintainer != "BellSoft <info@bell-sw.com>" {
		t.Fatalf("unexpected musl maintainer: %s", musl.Maintainer)
	}
	if !slices.Equal(musl.Licenses, []string{"MIT"}) {
		t.Fatalf("unexpected musl licenses: %#v", musl.Licenses)
	}
	if !slices.Equal(musl.InstalledFiles, []string{"lib/libc.musl-aarch64.so.1"}) {
		t.Fatalf("unexpected musl installed files: %#v", musl.InstalledFiles)
	}
	if musl.Digest == "" || !strings.HasPrefix(string(musl.Digest), "sha1:") {
		t.Fatalf("unexpected musl digest: %s", musl.Digest)
	}
	if !musl.HasDigestFrom(digest.SourceAPKInstalledDB) {
		t.Fatalf("the musl digest has no source: %v", musl.Digests)
	}

	busybox := pkgs[1]
	// so:libc.musl-aarch64.so.1 resolves to the package providing it, while the
	// negated busybox-extras dependency is dropped.
	if !slices.Equal(busybox.DependsOn, []string{"musl@1.2.5-r10"}) {
		t.Fatalf("unexpected busybox dependencies: %#v", busybox.DependsOn)
	}

	if !slices.Equal(result.SystemInstalledFiles, []string{"lib/libc.musl-aarch64.so.1", "bin/busybox"}) {
		t.Fatalf("unexpected system installed files: %#v", result.SystemInstalledFiles)
	}
}

func TestCorrectAPKSourceVersions(t *testing.T) {
	db := `P:ruby-4.0
V:4.0.10-r5
o:ruby-4.0
c:288f

P:ruby4.0-irb
V:1.16.0-r5
o:ruby-4.0
c:288f

P:libssl3
V:3.5.9-r0
o:openssl
c:old

P:openssl
V:3.5.10-r0
o:openssl
c:new

P:libcrypto3
V:3.5.9-r0
o:openssl
c:old

P:python3-pip
V:25.0-r1
o:python3
c:aaaa

P:python3-tk
V:3.14.0-r1
o:python3
c:aaaa

P:local
V:1.0-r0
`
	rootfs := t.TempDir()
	dbPath := filepath.Join(rootfs, "lib", "apk", "db", "installed")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte(db), 0o644); err != nil {
		t.Fatal(err)
	}
	// Trivy gives every source package the version of the package.
	result := trivytypes.Result{Class: trivytypes.ClassOSPkg}
	result.Packages, _ = parseAPKInstalledDB(context.Background(), strings.NewReader(db))
	results := trivytypes.Results{result}
	correctAPKSourceVersions(results, rootfs)

	want := map[string]string{
		"ruby-4.0":    "4.0.10-r5",
		"ruby4.0-irb": "4.0.10-r5",
		// An older build than that of the installed openssl package.
		"libssl3":    "3.5.9-r0",
		"libcrypto3": "3.5.9-r0",
		"openssl":    "3.5.10-r0",
		// The source is not installed and its packages disagree.
		"python3-pip": "",
		"python3-tk":  "",
		"local":       "",
	}
	got := make(map[string]string)
	for _, pkg := range results[0].Packages {
		got[pkg.Name] = pkg.SrcVersion
	}
	if !maps.Equal(got, want) {
		t.Fatalf("unexpected source versions: %#v", got)
	}
}

func TestAPK3AnalyzerRequiresOnlyTheApkToolsThreePath(t *testing.T) {
	analyzer := apk3PkgAnalyzer{}
	if !analyzer.Required(apk3InstalledDatabasePath, nil) {
		t.Fatalf("expected %s to be required", apk3InstalledDatabasePath)
	}
	// The apk-tools 2.x paths stay with Trivy's own analyzer, so the database is
	// never parsed twice.
	for _, filePath := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if analyzer.Required(filePath, nil) {
			t.Fatalf("expected %s not to be required", filePath)
		}
	}
}

func TestAlpaquitaOSAnalyzerDetectsReleaseChannel(t *testing.T) {
	result, err := alpaquitaOSAnalyzer{}.Analyze(context.Background(), analysisInput(alpaquitaReleaseFile, "stream\n"))
	if err != nil {
		t.Fatalf("analyze alpaquita release: %v", err)
	}
	if result.OS.Family != osFamilyAlpaquita || result.OS.Name != "stream" {
		t.Fatalf("unexpected OS: %#v", result.OS)
	}
}

func TestAlpaquitaOSAnalyzerIgnoresEmptyReleaseFile(t *testing.T) {
	result, err := alpaquitaOSAnalyzer{}.Analyze(context.Background(), analysisInput(alpaquitaReleaseFile, "\n"))
	if err != nil {
		t.Fatalf("analyze alpaquita release: %v", err)
	}
	if result != nil {
		t.Fatalf("unexpected analysis result: %#v", result)
	}
}

func TestAlpaquitaOSAnalyzerDetectsLTSChannel(t *testing.T) {
	// Stream is the rolling channel; 23 and 25 are LTS channels served from
	// their own apk repositories, so the channel has to reach the purl.
	result, err := alpaquitaOSAnalyzer{}.Analyze(context.Background(), analysisInput(alpaquitaReleaseFile, "23\n"))
	if err != nil {
		t.Fatalf("analyze alpaquita release: %v", err)
	}
	if result.OS.Name != "23" {
		t.Fatalf("unexpected OS: %#v", result.OS)
	}

	purl := &packageurl.PackageURL{Type: string(osFamilyAlpaquita), Name: "busybox", Version: "1.38.0-r2"}
	component := &core.Component{PkgIdentifier: ftypes.PkgIdentifier{PURL: purl}}
	normalizeAlpaquitaPurl(component, result.OS.Name)
	if got := purl.String(); got != "pkg:apk/alpaquita/busybox@1.38.0-r2?distro=alpaquita-23" {
		t.Fatalf("unexpected purl: %s", got)
	}
}

func TestAlpaquitaLibcAnalyzerRecordsLibcVariant(t *testing.T) {
	t.Cleanup(setAlpaquitaLibc(""))

	osRelease := "NAME=\"BellSoft Alpaquita Linux\"\nID=alpaquita\nID_LIKE=alpine\nVERSION_ID=stream\nLIBC_TYPE=glibc\n"
	if _, err := (alpaquitaLibcAnalyzer{}).Analyze(context.Background(), analysisInput("etc/os-release", osRelease)); err != nil {
		t.Fatalf("analyze os-release: %v", err)
	}
	if got := alpaquitaLibcType(); got != "glibc" {
		t.Fatalf("unexpected libc: %s", got)
	}

	// The libc variant is part of a package's identity, but it is not a release
	// channel: it is recorded as a property and never folded into the purl.
	purl := &packageurl.PackageURL{Type: string(osFamilyAlpaquita), Name: "busybox", Version: "1.38.0-r2"}
	component := &core.Component{PkgIdentifier: ftypes.PkgIdentifier{PURL: purl}}
	normalizeAlpaquitaPurl(component, "stream")
	if got := purl.String(); got != "pkg:apk/alpaquita/busybox@1.38.0-r2?distro=alpaquita-stream" {
		t.Fatalf("unexpected purl: %s", got)
	}
	if got := propertyValue(component.Properties, propertyPackageLibc); got != "glibc" {
		t.Fatalf("unexpected libc property: %s", got)
	}
}

func TestAlpaquitaLibcAnalyzerIgnoresOtherDistros(t *testing.T) {
	t.Cleanup(setAlpaquitaLibc(""))

	if _, err := (alpaquitaLibcAnalyzer{}).Analyze(context.Background(), analysisInput("etc/os-release", "ID=alpine\nVERSION_ID=3.22.5\n")); err != nil {
		t.Fatalf("analyze os-release: %v", err)
	}
	if got := alpaquitaLibcType(); got != "" {
		t.Fatalf("unexpected libc: %s", got)
	}
}

// setAlpaquitaLibc sets the recorded libc variant and returns a function
// restoring the previous value.
func setAlpaquitaLibc(libc string) func() {
	alpaquitaLibcMu.Lock()
	previous := alpaquitaLibc
	alpaquitaLibc = libc
	alpaquitaLibcMu.Unlock()
	return func() {
		alpaquitaLibcMu.Lock()
		alpaquitaLibc = previous
		alpaquitaLibcMu.Unlock()
	}
}

func TestNormalizeAlpaquitaPurlRewritesToApkType(t *testing.T) {
	t.Cleanup(setAlpaquitaLibc(""))

	purl := &packageurl.PackageURL{
		Type:       string(osFamilyAlpaquita),
		Name:       "busybox",
		Version:    "1.38.0-r2",
		Qualifiers: packageurl.Qualifiers{{Key: "arch", Value: "aarch64"}},
	}
	component := &core.Component{
		Name: "busybox",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL:   purl,
			BOMRef: purl.String(),
		},
	}

	normalizeAlpaquitaPurl(component, "stream")

	want := "pkg:apk/alpaquita/busybox@1.38.0-r2?arch=aarch64&distro=alpaquita-stream"
	if got := purl.String(); got != want {
		t.Fatalf("unexpected purl: %s", got)
	}
	if component.PkgIdentifier.BOMRef != want {
		t.Fatalf("unexpected bom-ref: %s", component.PkgIdentifier.BOMRef)
	}
	if component.Group != string(osFamilyAlpaquita) {
		t.Fatalf("unexpected group: %s", component.Group)
	}
}

func TestNormalizeAlpaquitaPurlLeavesOtherTypesAlone(t *testing.T) {
	purl := &packageurl.PackageURL{
		Type:      packageurl.TypeApk,
		Namespace: "alpine",
		Name:      "busybox",
		Version:   "1.37.0-r0",
	}
	component := &core.Component{PkgIdentifier: ftypes.PkgIdentifier{PURL: purl, BOMRef: purl.String()}}

	normalizeAlpaquitaPurl(component, "3.22.5")

	if got := purl.String(); got != "pkg:apk/alpine/busybox@1.37.0-r0" {
		t.Fatalf("unexpected purl: %s", got)
	}
}

func TestParseAPKCapabilitiesReadsApkToolsThreeDatabase(t *testing.T) {
	rootfs := t.TempDir()
	apkDBPath := filepath.Join(rootfs, "var", "lib", "apk", "db", "installed")
	if err := os.MkdirAll(filepath.Dir(apkDBPath), 0o755); err != nil {
		t.Fatalf("mkdir apk db dir: %v", err)
	}
	if err := os.WriteFile(apkDBPath, []byte(apk3InstalledDBFixture), 0o644); err != nil {
		t.Fatalf("write apk db: %v", err)
	}

	capabilities := parseAPKCapabilities(rootfs)
	if got := capabilities["busybox@1.38.0-r2"]; !slices.Equal(got, []string{"cmd:sh"}) {
		t.Fatalf("unexpected apk capabilities: %#v", got)
	}

	trustMetadata := parseAPKPackageTrust(rootfs)
	if got := trustMetadata["musl@1.2.5-r10"]; got.architecture != "aarch64" || got.maintainer != "BellSoft <info@bell-sw.com>" {
		t.Fatalf("unexpected apk trust metadata: %#v", got)
	}
}
