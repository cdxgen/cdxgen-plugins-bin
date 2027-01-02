package main

// Names for the packages of distributions that Trivy does not recognise, and for
// those that Docker builds for its hardened images.
//
// Trivy knows a fixed list of distributions. It reads the package databases of
// any other one too, but reports the operating system as "none" and gives the
// packages no purl. The names are added here, after the scan. An OS analyzer
// could not do this safely: when several analyzers report a distribution, the
// answer of one replaces or completes that of another, so one that accepts any
// ID would also change distributions that Trivy recognises by other files, such
// as Debian derivatives.
//
// cdxgen names these packages itself when the wrapper does not
// (addMissingOsPackagePurls in lib/inventory/osPackagePurl.js). Keep the rules the
// same in both, so that a package has one purl whichever of the two names it.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/package-url/packageurl-go"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
)

// maxOSReleaseBytes bounds os-release, which has a few hundred bytes.
const maxOSReleaseBytes = 1 << 20

// os-release belongs to the scanned image, and its values are repeated in the
// purl of every package. os-release(5) allows an ID no other characters, and no
// upper case letters, which openEuler has nevertheless.
var (
	safeDistroID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	safeDistroQualifier = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// vendorAliases holds the vendor of each ID that vulnerability feeds and Trivy
// spell in another way. It replaces the ID in the namespace and in the distro
// qualifier.
var vendorAliases = map[string]string{
	"alma":        "almalinux",
	"amazonlinux": "amazon",
	"amzn":        "amazon",
	"azurelinux":  "azure-linux",
	"cbl-mariner": "azure-linux",
	"mariner":     "azure-linux",
	"ol":          "oracle",
	"rhel":        "redhat",
	"rocky-linux": "rocky",
}

// namespaceAliases holds vendors that publish several distributions. They share
// the namespace, and the distro qualifier keeps them apart. Red Hat names the
// packages of Red Hat Hardened Images, whose ID is hummingbird, as
// pkg:rpm/redhat/...?distro=hummingbird-<VERSION_ID> in its advisories.
var namespaceAliases = map[string]string{
	"hummingbird":         "redhat",
	"opensuse-leap":       "opensuse",
	"opensuse-tumbleweed": "opensuse",
}

// Docker Hardened Images have packages that Docker built and can have packages
// of the distribution they are based on, with separate advisories:
// pkg:apk/dhi/... and pkg:deb/dhi/... for the former only. The maintainer in the
// package database tells who built a package.
const (
	dhiID         = "dhi"
	dhiMaintainer = "<dhi@docker.com>"
)

// dhiUpstream names the distributions that the images are based on by the type
// of their packages.
var dhiUpstream = map[string]string{
	packageurl.TypeApk:    "alpine",
	packageurl.TypeDebian: "debian",
}

// osRelease is what os-release says about the distribution.
type osRelease struct {
	id        string
	version   string
	namespace string
	// qualifier is empty when os-release has a version that no purl can carry.
	qualifier string
}

// nameOSPackages gives the OS packages that have no purl one, and names the
// operating system after the distribution. Trivy gives every OS package of a
// distribution it recognises a purl, so a report of one is not changed. The
// exception is an image of Docker that is based on Debian, which Trivy
// recognises as Debian: the packages that Docker built are renamed.
//
// The result type, and with it the Type and PkgType properties, stays what Trivy
// set it to. It decides how the encoder treats a result, so it must not come
// from the image.
func nameOSPackages(report *trivytypes.Report, rootfsTarget string) {
	release, ok := readDistro(rootfsTarget)
	if !ok {
		return
	}
	var packages []*ftypes.Package
	for _, result := range report.Results {
		if result.Class != trivytypes.ClassOSPkg {
			continue
		}
		for i := range result.Packages {
			pkg := &result.Packages[i]
			if pkg.Name != "" && pkg.Version != "" && (pkg.Identifier.PURL == nil || release.builtByDocker(pkg)) {
				packages = append(packages, pkg)
			}
		}
	}
	if len(packages) == 0 {
		return
	}
	report.Metadata.OS = &ftypes.OS{Family: ftypes.OSType(release.id), Name: release.version}
	databaseType := dpkgOrAPK(rootfsTarget)
	for _, pkg := range packages {
		purlType := databaseType
		if isRPM(pkg) {
			purlType = packageurl.TypeRPM
		}
		if purlType != "" {
			pkg.Identifier.PURL = release.purl(purlType, pkg)
		}
	}
}

func (r osRelease) builtByDocker(pkg *ftypes.Package) bool {
	return r.id == dhiID && strings.HasSuffix(pkg.Maintainer, dhiMaintainer)
}

// isRPM tells an rpm by its ID, the only one that goes on after the version: it
// ends with the architecture, or with a dot when there is none.
func isRPM(pkg *ftypes.Package) bool {
	return pkg.Release != "" && strings.HasPrefix(pkg.ID, pkg.Name+"@"+pkg.Version+"-"+pkg.Release+".")
}

// dpkgOrAPK returns the purl type of the packages that are not rpms, or an empty
// string when the root filesystem has neither a dpkg nor an apk database, or
// both.
func dpkgOrAPK(rootfsTarget string) string {
	rootfs := newRootFilesystem(rootfsTarget)
	exists := func(names ...string) bool {
		for _, name := range names {
			if _, _, err := rootfs.stat(name, true); err == nil {
				return true
			}
		}
		return false
	}
	isDebian := exists("var/lib/dpkg/status", "var/lib/dpkg/status.d")
	isAPK := exists(apkDBPaths...)
	switch {
	case isDebian == isAPK:
		return ""
	case isDebian:
		return packageurl.TypeDebian
	default:
		return packageurl.TypeApk
	}
}

// purl names a package as Trivy names those of the distributions it knows.
func (r osRelease) purl(purlType string, pkg *ftypes.Package) *packageurl.PackageURL {
	version := pkg.Version
	if pkg.Release != "" {
		version += "-" + pkg.Release
	}
	namespace, distro := r.namespace, r.qualifier
	if upstream, ok := dhiUpstream[purlType]; ok && r.id == dhiID && !r.builtByDocker(pkg) {
		namespace = upstream
		if distro != "" {
			distro = upstream + strings.TrimPrefix(distro, dhiID)
		}
	}
	var qualifiers packageurl.Qualifiers
	add := func(key, value string) {
		if value != "" {
			qualifiers = append(qualifiers, packageurl.Qualifier{Key: key, Value: value})
		}
	}
	// Trivy says None for an rpm without an architecture, such as a gpg-pubkey.
	if pkg.Arch != "None" {
		add("arch", pkg.Arch)
	}
	add("distro", distro)
	if pkg.Epoch != 0 {
		add("epoch", strconv.Itoa(pkg.Epoch))
	}
	if purlType == packageurl.TypeRPM {
		add("modularitylabel", pkg.Modularitylabel)
	}
	name := pkg.Name
	if purlType != packageurl.TypeRPM {
		// The purl types deb and apk have lower case names.
		name = strings.ToLower(name)
	}
	return packageurl.NewPackageURL(purlType, namespace, name, version, qualifiers, "")
}

// readDistro reads the distribution from os-release. ID_LIKE does not name it,
// since its packages are not those of the distribution it is based on.
func readDistro(rootfsTarget string) (osRelease, bool) {
	// /etc/os-release comes first and is usually a link to the other one.
	fields := readReleaseFile(rootfsTarget, "etc/os-release", "usr/lib/os-release")
	if !safeDistroID.MatchString(fields["ID"]) || isOpenWrt(rootfsTarget, fields) {
		return osRelease{}, false
	}
	id := strings.ToLower(fields["ID"])
	// "linux" is the ID of a system that does not say which distribution it is.
	// cdxgen does not accept "constructor", the name of a JavaScript property.
	if id == "linux" || id == "constructor" {
		return osRelease{}, false
	}
	release := osRelease{id: id, version: fields["VERSION_ID"], namespace: id, qualifier: id}
	if release.version != "" {
		release.qualifier += "-" + release.version
	}
	for alias, vendor := range vendorAliases {
		if id == alias {
			release.namespace = vendor
		}
		if version, ok := strings.CutPrefix(release.qualifier, alias+"-"); ok {
			release.qualifier = vendor + "-" + version
			break
		}
	}
	if vendor, ok := namespaceAliases[id]; ok {
		release.namespace = vendor
	}
	if !safeDistroQualifier.MatchString(release.qualifier) {
		release.version, release.qualifier = "", ""
	}
	return release, true
}

// isOpenWrt recognises OpenWrt and the systems built on it, whose packages are
// left without a purl. cdxgen reads their databases itself, since Trivy reads no
// opkg database and drops the apk packages with a commit in the version. It
// would add those that the wrapper names to its own, with the path of the source
// directory as the name of a source package.
func isOpenWrt(rootfsTarget string, osRelease map[string]string) bool {
	ids := strings.Fields(strings.ToLower(osRelease["ID"] + " " + osRelease["ID_LIKE"]))
	return slices.Contains(ids, "openwrt") || readReleaseFile(rootfsTarget, "etc/openwrt_release")["DISTRIB_ID"] != ""
}

// readReleaseFile returns the fields of the first of the files that can be read.
func readReleaseFile(rootfsTarget string, names ...string) map[string]string {
	rootfs := newRootFilesystem(rootfsTarget)
	for _, name := range names {
		resolved, info, err := rootfs.stat(name, true)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxOSReleaseBytes {
			continue
		}
		data, err := readLimited(rootfs.hostPath(resolved), maxOSReleaseBytes)
		if err != nil {
			continue
		}
		fields := make(map[string]string)
		for line := range strings.Lines(string(data)) {
			key, value, found := strings.Cut(line, "=")
			if found && !strings.HasPrefix(line, "#") {
				fields[strings.TrimSpace(key)] = unquote(strings.TrimSpace(value))
			}
		}
		return fields
	}
	return nil
}

// unquote removes one quotation mark from each end.
func unquote(value string) string {
	if value != "" && strings.ContainsRune(`"'`, rune(value[0])) {
		value = value[1:]
	}
	if value != "" && strings.ContainsRune(`"'`, rune(value[len(value)-1])) {
		value = value[:len(value)-1]
	}
	return value
}
