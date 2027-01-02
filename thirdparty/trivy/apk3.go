package main

// apk-tools 3.x support.
//
// Alpine and its apk-tools 2.x derivatives keep the installed-package database
// at lib/apk/db/installed (or usr/lib/apk/db/installed), the two paths Trivy's
// own apk analyzer looks at. apk-tools 3.x, used by BellSoft Alpaquita Linux,
// moved the database to var/lib/apk/db/installed while keeping the same
// paragraph text format, so neither the packages nor the OS of such an image
// are detected by Trivy. The analyzers below add that path and the Alpaquita
// os-release ID.
//
// The database parser follows the same field handling as
// github.com/aquasecurity/trivy/pkg/fanal/analyzer/pkg/apk (Apache-2.0), whose
// parser is unexported.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	apkVersion "github.com/knqyf263/go-apk-version"
	"github.com/package-url/packageurl-go"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/licensing"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
)

const (
	analyzerTypeAPK3          = analyzer.Type("apk3-pkg")
	analyzerTypeAlpaquitaOS   = analyzer.Type("alpaquita-os")
	analyzerTypeAlpaquitaLibc = analyzer.Type("alpaquita-libc")
	analyzerVersionAPK3       = 2
	analyzerVersionAlpaquita  = 1
	osFamilyAlpaquita         = ftypes.OSType("alpaquita")
	alpaquitaReleaseFile      = "etc/alpaquita-release"
	apk3InstalledDatabasePath = "var/lib/apk/db/installed"
	// maxAPKLineLength is the longest line that is read. All provides of a
	// package are in one line.
	maxAPKLineLength = 16 << 20
)

var osReleaseFiles = []string{"etc/os-release", "usr/lib/os-release"}

func init() {
	analyzer.RegisterAnalyzer(apk3PkgAnalyzer{})
	analyzer.RegisterAnalyzer(alpaquitaOSAnalyzer{})
	analyzer.RegisterAnalyzer(alpaquitaLibcAnalyzer{})
}

// apkDBPaths are the installed-package databases of every apk-tools generation.
var apkDBPaths = []string{
	"lib/apk/db/installed",
	"usr/lib/apk/db/installed",
	apk3InstalledDatabasePath,
}

type apk3PkgAnalyzer struct{}

func (a apk3PkgAnalyzer) Analyze(ctx context.Context, input analyzer.AnalysisInput) (*analyzer.AnalysisResult, error) {
	ctx = log.WithContextPrefix(ctx, "apk3")
	pkgs, installedFiles := parseAPKInstalledDB(ctx, input.Content)
	return &analyzer.AnalysisResult{
		PackageInfos: []ftypes.PackageInfo{
			{
				FilePath: input.FilePath,
				Packages: pkgs,
			},
		},
		SystemInstalledFiles: installedFiles,
	}, nil
}

func (a apk3PkgAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return filePath == apk3InstalledDatabasePath
}

func (a apk3PkgAnalyzer) Type() analyzer.Type { return analyzerTypeAPK3 }

func (a apk3PkgAnalyzer) Version() int { return analyzerVersionAPK3 }

func (a apk3PkgAnalyzer) StaticPaths() []string { return []string{apk3InstalledDatabasePath} }

type alpaquitaOSAnalyzer struct{}

func (a alpaquitaOSAnalyzer) Analyze(_ context.Context, input analyzer.AnalysisInput) (*analyzer.AnalysisResult, error) {
	data, err := io.ReadAll(input.Content)
	if err != nil {
		return nil, err
	}
	// The file holds the release channel on a single line, matching VERSION_ID
	// in os-release: "stream" for the rolling channel, or the LTS release
	// ("23", "25"). Each channel is a separate apk repository
	// (packages.bell-sw.com/alpaquita/<libc>/<channel>/core) with its own
	// package versions, so the channel has to reach the purl.
	version := strings.TrimSpace(string(data))
	if version == "" {
		return nil, nil
	}
	return &analyzer.AnalysisResult{
		OS: ftypes.OS{
			Family: osFamilyAlpaquita,
			Name:   version,
		},
	}, nil
}

func (a alpaquitaOSAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return filePath == alpaquitaReleaseFile
}

func (a alpaquitaOSAnalyzer) Type() analyzer.Type { return analyzerTypeAlpaquitaOS }

func (a alpaquitaOSAnalyzer) Version() int { return analyzerVersionAlpaquita }

func (a alpaquitaOSAnalyzer) StaticPaths() []string { return []string{alpaquitaReleaseFile} }

// Alpaquita publishes every channel twice, once per libc
// (packages.bell-sw.com/alpaquita/musl/... and .../glibc/...), and the two
// builds of a package share its name and version — a stream image carries
// busybox 1.38.0-r2 whether it is the musl or the glibc build. The libc is
// therefore part of a package's identity, but it is not a release channel and
// must not be folded into the `distro` qualifier, so it is recorded as a
// property instead.
//
// os-release is the only place the libc is stated, and it has to be read
// through an analyzer rather than off disk: cdxgen scans images by reference as
// well as unpacked root filesystems, and only the analyzer sees the applied
// layers in both cases. Analyzers cannot return anything but OS and package
// data, hence the process-wide value below; each wrapper invocation scans
// exactly one target.
var (
	alpaquitaLibcMu sync.Mutex
	alpaquitaLibc   string
)

type alpaquitaLibcAnalyzer struct{}

func (a alpaquitaLibcAnalyzer) Analyze(_ context.Context, input analyzer.AnalysisInput) (*analyzer.AnalysisResult, error) {
	data, err := io.ReadAll(input.Content)
	if err != nil {
		return nil, err
	}
	var id, libc string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "ID":
			id = value
		case "LIBC_TYPE":
			libc = value
		}
	}
	if id != string(osFamilyAlpaquita) || libc == "" {
		return nil, nil
	}
	alpaquitaLibcMu.Lock()
	alpaquitaLibc = libc
	alpaquitaLibcMu.Unlock()
	// The OS itself is reported from etc/alpaquita-release; this analyzer only
	// contributes the libc variant.
	return nil, nil
}

func (a alpaquitaLibcAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return slices.Contains(osReleaseFiles, filePath)
}

func (a alpaquitaLibcAnalyzer) Type() analyzer.Type { return analyzerTypeAlpaquitaLibc }

func (a alpaquitaLibcAnalyzer) Version() int { return analyzerVersionAlpaquita }

func (a alpaquitaLibcAnalyzer) StaticPaths() []string { return osReleaseFiles }

// alpaquitaLibcType returns the libc variant of the scanned target, if known.
func alpaquitaLibcType() string {
	alpaquitaLibcMu.Lock()
	defer alpaquitaLibcMu.Unlock()
	return alpaquitaLibc
}

// normalizeAlpaquitaPurl rewrites the purl of an Alpaquita component to the apk
// purl type. Trivy maps only its own built-in apk families to `pkg:apk`, so a
// family it does not know becomes the purl type itself (`pkg:alpaquita/curl`);
// the packages are apk packages published by BellSoft, so they belong under
// `pkg:apk/alpaquita/curl@...?distro=alpaquita-stream`, the spelling every other apk
// distro (alpine, wolfi, chainguard) already uses. The `distro` qualifier is
// added here for the same reason: Trivy stamps it only for the apk families it
// knows.
func normalizeAlpaquitaPurl(component *core.Component, osName string) {
	purl := component.PkgIdentifier.PURL
	if purl == nil || purl.Type != string(osFamilyAlpaquita) {
		return
	}
	purl.Type = packageurl.TypeApk
	purl.Namespace = string(osFamilyAlpaquita)
	component.Group = purl.Namespace
	if osName != "" && purl.Qualifiers.Map()["distro"] == "" {
		purl.Qualifiers = append(purl.Qualifiers, packageurl.Qualifier{
			Key:   "distro",
			Value: fmt.Sprintf("%s-%s", osFamilyAlpaquita, osName),
		})
		sort.Slice(purl.Qualifiers, func(i, j int) bool {
			return purl.Qualifiers[i].Key < purl.Qualifiers[j].Key
		})
	}
	if component.PkgIdentifier.BOMRef != "" {
		component.PkgIdentifier.BOMRef = purl.String()
	}
	if libc := alpaquitaLibcType(); libc != "" {
		component.Properties = appendProperties(component.Properties,
			core.Property{Name: propertyPackageLibc, Value: libc})
	}
}

// parseAPKInstalledDB parses an apk installed database and returns its packages
// along with every file they own.
func parseAPKInstalledDB(ctx context.Context, r io.Reader) ([]ftypes.Package, []string) {
	var (
		pkgs           []ftypes.Package
		pkg            ftypes.Package
		version        string
		dir            string
		installedFiles []string
		provides       = make(map[string]string) // provided name -> package ID
	)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, maxAPKLineLength)
	for scanner.Scan() {
		line := scanner.Text()
		// An empty line ends a package paragraph.
		if len(line) < 2 {
			if !pkg.Empty() {
				pkgs = append(pkgs, pkg)
			}
			pkg = ftypes.Package{}
			continue
		}

		// ref. https://wiki.alpinelinux.org/wiki/Apk_spec
		switch line[:2] {
		case "P:":
			pkg.Name = line[2:]
		case "V:":
			version = line[2:]
			if !apkVersion.Valid(version) {
				log.WarnContext(ctx, "Invalid version found", warningCode(warnDatabaseIncomplete),
					log.String("name", pkg.Name), log.String("version", version))
				continue
			}
			pkg.Version = version
		case "o:":
			pkg.SrcName = line[2:]
			pkg.SrcVersion = version
		case "L:":
			pkg.Licenses = licensing.LaxSplitLicenses(line[2:])
		case "F:":
			dir = line[2:]
		case "R:":
			absPath := path.Join(dir, line[2:])
			pkg.InstalledFiles = append(pkg.InstalledFiles, absPath)
			installedFiles = append(installedFiles, absPath)
		case "p:": // provides, space separated
			for _, p := range strings.Fields(line[2:]) {
				provides[trimVersionRequirement(p)] = pkg.ID
			}
		case "D:": // dependencies, space separated
			pkg.DependsOn = parseAPKDependencies(line[2:])
		case "A:":
			pkg.Arch = line[2:]
		case "C:":
			if d := decodeAPKChecksum(ctx, line[2:]); d != "" {
				pkg.Digest = d
				pkg.AddDigests(digest.NewSourcedDigest(d, digest.SourceAPKInstalledDB))
			}
		case "m:":
			pkg.Maintainer = line[2:]
		}

		if pkg.Name != "" && pkg.Version != "" {
			pkg.ID = fmt.Sprintf("%s@%s", pkg.Name, pkg.Version)
			// A dependency may name either a package or a provide, so package
			// names are recorded as provides too.
			provides[pkg.Name] = pkg.ID
		}
	}
	if !pkg.Empty() {
		pkgs = append(pkgs, pkg)
	}
	if err := scanner.Err(); err != nil {
		log.WarnContext(ctx, "An apk database could not be read completely, packages are missing",
			warningCode(warnDatabaseIncomplete), log.FilePath(apk3InstalledDatabasePath), log.Err(err))
	}

	pkgs = uniqueAPKPkgs(pkgs)
	resolveAPKDependencies(pkgs, provides)
	return pkgs, installedFiles
}

// apkRecord is what the installed database states about the build of a package.
type apkRecord struct {
	name    string
	version string
	origin  string
	commit  string
}

// apkBuild is one build of a source package. Its packages share the commit.
type apkBuild struct {
	origin string
	commit string
}

// correctAPKSourceVersions replaces the source versions that Trivy gives to apk
// packages. The installed database names the source package of a package (o:) but
// not its version, and Trivy takes the version of the package itself. A
// subpackage can have a version of its own: ruby4.0-irb 1.16.0-r5 is built from
// ruby-4.0 4.0.10-r5.
//
// Within one build, the package named like the source has its version. Without
// it, the source has the version that all installed packages of the build share.
// Packages with different versions leave the version unknown, and none is given.
func correctAPKSourceVersions(results trivytypes.Results, rootfsTarget string) {
	records := make(map[string]apkRecord)
	for _, dbPath := range apkDBPaths {
		if data, ok := readRegularFile(rootfsTarget, dbPath); ok {
			readAPKRecords(string(data), records)
		}
	}
	versions := apkSourceVersions(records)
	for _, result := range results {
		if result.Class != trivytypes.ClassOSPkg {
			continue
		}
		for i := range result.Packages {
			pkg := &result.Packages[i]
			record, ok := records[fmt.Sprintf("%s@%s", pkg.Name, pkg.Version)]
			if ok && record.origin != "" && record.origin == pkg.SrcName {
				pkg.SrcVersion = versions[apkBuild{record.origin, record.commit}]
			}
		}
	}
}

// readAPKRecords adds the packages of an installed database to records, by name
// and version.
func readAPKRecords(data string, records map[string]apkRecord) {
	var record apkRecord
	flush := func() {
		if record.name != "" && record.version != "" {
			records[fmt.Sprintf("%s@%s", record.name, record.version)] = record
		}
		record = apkRecord{}
	}
	for line := range strings.Lines(data) {
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 2 {
			flush()
			continue
		}
		switch line[:2] {
		case "P:":
			record.name = line[2:]
		case "V:":
			record.version = line[2:]
		case "o:":
			record.origin = line[2:]
		case "c:":
			record.commit = line[2:]
		}
	}
	flush()
}

// apkSourceVersions returns the version of the source package of each build, and
// an empty one where the packages disagree.
func apkSourceVersions(records map[string]apkRecord) map[apkBuild]string {
	named := make(map[apkBuild]string)
	shared := make(map[apkBuild]string)
	for _, record := range records {
		build := apkBuild{record.origin, record.commit}
		if record.name == record.origin {
			named[build] = record.version
		}
		if version, ok := shared[build]; ok && version != record.version {
			shared[build] = ""
		} else if !ok {
			shared[build] = record.version
		}
	}
	maps.Copy(shared, named)
	return shared
}

func parseAPKDependencies(line string) []string {
	var dependsOn []string
	for _, d := range strings.Fields(line) {
		// e.g. D:!uclibc-utils scanelf musl=1.1.14-r10 so:libc.musl-x86_64.so.1
		if strings.HasPrefix(d, "!") {
			continue
		}
		dependsOn = append(dependsOn, trimVersionRequirement(d))
	}
	return dependsOn
}

// resolveAPKDependencies replaces dependency names and provides with the IDs of
// the packages satisfying them, dropping the ones nothing installed provides.
func resolveAPKDependencies(pkgs []ftypes.Package, provides map[string]string) {
	for i := range pkgs {
		var resolved []string
		for _, d := range pkgs[i].DependsOn {
			if pkgID, ok := provides[d]; ok {
				resolved = append(resolved, pkgID)
			}
		}
		sort.Strings(resolved)
		resolved = slices.Compact(resolved)
		if len(resolved) == 0 {
			resolved = nil
		}
		pkgs[i].DependsOn = resolved
	}
}

func uniqueAPKPkgs(pkgs []ftypes.Package) []ftypes.Package {
	var uniqPkgs []ftypes.Package
	seen := make(map[string]struct{}, len(pkgs))
	for _, pkg := range pkgs {
		if _, ok := seen[pkg.Name]; ok {
			continue
		}
		seen[pkg.Name] = struct{}{}
		uniqPkgs = append(uniqPkgs, pkg)
	}
	return uniqPkgs
}

// decodeAPKChecksum decodes the base64 package checksum field.
// ref. https://wiki.alpinelinux.org/wiki/Apk_spec#Package_Checksum_Field
func decodeAPKChecksum(ctx context.Context, value string) digest.Digest {
	alg := digest.MD5
	if strings.HasPrefix(value, "Q1") {
		alg = digest.SHA1
		value = value[2:]
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		log.DebugContext(ctx, "Unable to decode digest", log.Err(err))
		return ""
	}
	return digest.NewDigestFromString(alg, hex.EncodeToString(decoded))
}
