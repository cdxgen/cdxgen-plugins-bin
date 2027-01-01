package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// cyclonedxDocument has the parts of the wrapper's output the tests look at.
type cyclonedxDocument struct {
	Components []struct {
		BOMRef     string `json:"bom-ref"`
		Type       string `json:"type"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		PURL       string `json:"purl"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

// scanRoot runs the rootfs command, as cdxgen does, and returns its output.
func scanRoot(t *testing.T, rootfs string) cyclonedxDocument {
	t.Helper()
	output := filepath.Join(t.TempDir(), "bom.json")
	args := os.Args
	defer func() { os.Args = args }()
	os.Args = []string{"trivy-cdxgen", "rootfs", "--cache-dir", t.TempDir(), "--output", output, rootfs}
	if code := run(); code != 0 {
		t.Fatalf("the scan failed with code %d", code)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var document cyclonedxDocument
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

// purls returns the purls of the packages by name. A package without a purl has
// an empty one.
func (d cyclonedxDocument) purls() map[string]string {
	purls := make(map[string]string)
	for _, component := range d.Components {
		if component.Type == "library" {
			purls[component.Name] = component.PURL
		}
	}
	return purls
}

// operatingSystem returns the name and version of the operating system.
func (d cyclonedxDocument) operatingSystem() string {
	for _, component := range d.Components {
		if component.Type == "operating-system" {
			return strings.TrimSpace(component.Name + " " + component.Version)
		}
	}
	return ""
}

func (d cyclonedxDocument) property(componentName, name string) string {
	for _, component := range d.Components {
		if component.Name != componentName {
			continue
		}
		for _, property := range component.Properties {
			if property.Name == "aquasecurity:trivy:"+name {
				return property.Value
			}
		}
	}
	return ""
}

func assertPURLs(t *testing.T, document cyclonedxDocument, want map[string]string) {
	t.Helper()
	if got := document.purls(); !maps.Equal(got, want) {
		t.Errorf("unexpected purls:\ngot  %q\nwant %q", got, want)
	}
}

var toolRPM = rpmdb.PackageInfo{Name: "tool", Version: "1.0", Release: "1", Arch: "x86_64"}

func rpmRootfs(t *testing.T, osRelease string, pkgs ...rpmdb.PackageInfo) string {
	t.Helper()
	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/os-release", osRelease, 0o644)
	writeRPMDB(t, rootfs, pkgs...)
	return rootfs
}

func TestScanNamesRPMsOfUnknownDistros(t *testing.T) {
	epoch := 4
	document := scanRoot(t, rpmRootfs(t, "NAME=\"Anolis OS\"\nVERSION_ID=\"8.6\"\nID=\"anolis\"\nID_LIKE=\"rhel fedora centos\"\n",
		rpmdb.PackageInfo{
			Name: "perl", Version: "5.26.3", Release: "422.an8", Arch: "x86_64", Epoch: &epoch,
			Modularitylabel: "perl:5.26:8020:abc", Requires: []string{"libstdc++"},
		},
		rpmdb.PackageInfo{Name: "libstdc++", Version: "8.5.0", Release: "10.an8", Arch: "x86_64", Provides: []string{"libstdc++"}},
		rpmdb.PackageInfo{Name: "gpg-pubkey", Version: "b25e7f66", Release: "5dad5bcf"},
	))
	perl := "pkg:rpm/anolis/perl@5.26.3-422.an8?arch=x86_64&distro=anolis-8.6&epoch=4&modularitylabel=perl:5.26:8020:abc"
	libstdcxx := "pkg:rpm/anolis/libstdc%2B%2B@8.5.0-10.an8?arch=x86_64&distro=anolis-8.6"
	assertPURLs(t, document, map[string]string{
		"perl":       perl,
		"libstdc++":  libstdcxx,
		"gpg-pubkey": "pkg:rpm/anolis/gpg-pubkey@b25e7f66-5dad5bcf?distro=anolis-8.6",
	})
	if got := document.operatingSystem(); got != "anolis 8.6" {
		t.Errorf("unexpected operating system: %q", got)
	}
	for _, component := range document.Components {
		if component.Name == "perl" && component.Version != "4:5.26.3-422.an8" {
			t.Errorf("unexpected version: %q", component.Version)
		}
		if component.Type == "library" && component.BOMRef != component.PURL {
			t.Errorf("unexpected bom-ref: %q", component.BOMRef)
		}
	}
	if !slices.ContainsFunc(document.Dependencies, func(dependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}) bool {
		return dependency.Ref == perl && slices.Contains(dependency.DependsOn, libstdcxx)
	}) {
		t.Errorf("perl does not depend on libstdc++: %v", document.Dependencies)
	}
	// What Trivy uses to tell packages and results apart stays as it was.
	for name, want := range map[string]string{"PkgID": "perl@5.26.3-422.an8.x86_64", "PkgType": "none"} {
		if got := document.property("perl", name); got != want {
			t.Errorf("unexpected %s: %q", name, got)
		}
	}
	for name, want := range map[string]string{"Class": "os-pkgs", "Type": "none", "OSFamily": "anolis", "OSName": "8.6"} {
		if got := document.property("anolis", name); got != want {
			t.Errorf("unexpected %s: %q", name, got)
		}
	}
}

func TestScanReadsTheDistroAsCdxgenDoes(t *testing.T) {
	for name, tt := range map[string]struct {
		osRelease string
		purl      string
		os        string
	}{
		"hummingbird": {
			"ID=hummingbird\nVERSION_ID=20251124\nID_LIKE=fedora\n",
			"pkg:rpm/redhat/tool@1.0-1?arch=x86_64&distro=hummingbird-20251124", "hummingbird 20251124",
		},
		"upper case ID": {
			"ID=\"openEuler\"\nVERSION_ID=\"24.03\"\n",
			"pkg:rpm/openeuler/tool@1.0-1?arch=x86_64&distro=openeuler-24.03", "openeuler 24.03",
		},
		"no version": {
			"ID='mageia'\n", "pkg:rpm/mageia/tool@1.0-1?arch=x86_64&distro=mageia", "mageia",
		},
		"version that no purl can carry": {
			"ID=mageia\nVERSION_ID=\"9&epoch=1 (x)\"\n", "pkg:rpm/mageia/tool@1.0-1?arch=x86_64", "mageia",
		},
		"version that is too long": {
			"ID=mageia\nVERSION_ID=" + strings.Repeat("9", 122) + "\n", "pkg:rpm/mageia/tool@1.0-1?arch=x86_64", "mageia",
		},
		"vendor with an alias": {
			"ID=cbl-mariner\nVERSION_ID=2.0\n",
			"pkg:rpm/azure-linux/tool@1.0-1?arch=x86_64&distro=azure-linux-2.0", "cbl-mariner 2.0",
		},
		"namespace with an alias": {
			"ID=opensuse-leap\n", "pkg:rpm/opensuse/tool@1.0-1?arch=x86_64&distro=opensuse-leap", "opensuse-leap",
		},
		"comments, spaces, duplicates and carriage returns": {
			"#ID=fedora\r\n ID = \"first\"\r\nID=mageia\r\nVERSION_ID = 9 \r\nno value\r\n",
			"pkg:rpm/mageia/tool@1.0-1?arch=x86_64&distro=mageia-9", "mageia 9",
		},
		"ID that is a type of language package": {
			"ID=jar\n", "pkg:rpm/jar/tool@1.0-1?arch=x86_64&distro=jar", "jar",
		},
	} {
		t.Run(name, func(t *testing.T) {
			document := scanRoot(t, rpmRootfs(t, tt.osRelease, toolRPM))
			assertPURLs(t, document, map[string]string{"tool": tt.purl})
			if got := document.operatingSystem(); got != tt.os {
				t.Errorf("unexpected operating system: %q", got)
			}
		})
	}
}

func TestScanNamesNoPackagesWithoutASafeID(t *testing.T) {
	for _, osRelease := range []string{
		"", "ID_LIKE=fedora\nVERSION_ID=9\n", "ID=linux\n", "ID=constructor\n", "ID=..\n", "ID=../../etc\n",
		"ID=foo/bar\n", "ID=foo?arch=x#y\n", "ID=foo%2Fbar\n", "ID=\"foo bar\"\n", "ID=f\u043e\u043e\n", "ID=\u0130x\n",
		"ID=" + strings.Repeat("a", 65) + "\n",
		"ID=mageia\n#" + strings.Repeat(" ", maxOSReleaseBytes),
	} {
		document := scanRoot(t, rpmRootfs(t, osRelease, toolRPM))
		assertPURLs(t, document, map[string]string{"tool": ""})
		if got := document.operatingSystem(); got != "none" {
			t.Errorf("unexpected operating system for %.40q: %q", osRelease, got)
		}
	}
}

func TestScanResolvesOSReleaseInTheRootFilesystem(t *testing.T) {
	const fromUsr = "pkg:rpm/mageia/tool@1.0-1?arch=x86_64&distro=mageia-9"
	hostFile := filepath.Join(t.TempDir(), "host-release")
	if err := os.WriteFile(hostFile, []byte("ID=host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct{ link, file, purl string }{
		"relative link":              {"../usr/lib/os-release", "usr/lib/os-release", fromUsr},
		"absolute link":              {"/usr/lib/os-release", "usr/lib/os-release", fromUsr},
		"link to another file":       {"/usr/share/release", "usr/share/release", fromUsr},
		"link above the root":        {"../../../usr/lib/os-release", "usr/lib/os-release", fromUsr},
		"no file in etc":             {"", "usr/lib/os-release", fromUsr},
		"broken link":                {"missing", "usr/lib/os-release", fromUsr},
		"link to itself":             {"os-release", "usr/lib/os-release", fromUsr},
		"link to a file of the host": {hostFile, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			writeRPMDB(t, rootfs, toolRPM)
			if tt.link != "" {
				symlink(t, tt.link, filepath.Join(rootfs, "etc", "os-release"))
			}
			if tt.file != "" {
				writeFile(t, rootfs, tt.file, "ID=mageia\nVERSION_ID=9\n", 0o644)
			}
			assertPURLs(t, scanRoot(t, rootfs), map[string]string{"tool": tt.purl})
		})
	}

	// The first file counts, even if only the other one has an ID.
	rootfs := rpmRootfs(t, "NAME=Unnamed\n", toolRPM)
	writeFile(t, rootfs, "usr/lib/os-release", "ID=mageia\n", 0o644)
	assertPURLs(t, scanRoot(t, rootfs), map[string]string{"tool": ""})
}

func TestScanNamesDPKGAndAPKPackagesByTheirDatabase(t *testing.T) {
	const (
		osRelease = "ID=wizos\nID_LIKE=\"alpine debian\"\nVERSION_ID=3.23\n"
		status    = "Package: tool\nStatus: install ok installed\nVersion: 2:1.0-1\nArchitecture: amd64\n\n"
		installed = "P:Tool\nV:1.0-r1\nA:x86_64\n\n"
	)
	for name, tt := range map[string]struct {
		files map[string]string
		name  string
		purl  string
		os    string
	}{
		"dpkg": {
			map[string]string{"var/lib/dpkg/status": status},
			"tool", "pkg:deb/wizos/tool@1.0-1?arch=amd64&distro=wizos-3.23&epoch=2", "wizos 3.23",
		},
		"dpkg status directory": {
			map[string]string{"var/lib/dpkg/status.d/tool": status},
			"tool", "pkg:deb/wizos/tool@1.0-1?arch=amd64&distro=wizos-3.23&epoch=2", "wizos 3.23",
		},
		"apk": {
			map[string]string{"lib/apk/db/installed": installed},
			"Tool", "pkg:apk/wizos/tool@1.0-r1?arch=x86_64&distro=wizos-3.23", "wizos 3.23",
		},
		// Trivy takes the distribution from the repositories, but gives no purl.
		"apk with the repositories of Alpine": {
			map[string]string{
				"lib/apk/db/installed": installed,
				"etc/apk/repositories": "https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n",
			},
			"Tool", "pkg:apk/wizos/tool@1.0-r1?arch=x86_64&distro=wizos-3.23", "wizos 3.23",
		},
		"both": {
			map[string]string{"lib/apk/db/installed": installed, "var/lib/dpkg/status": ""},
			"Tool", "", "wizos 3.23",
		},
	} {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			writeFile(t, rootfs, "etc/os-release", osRelease, 0o644)
			for file, content := range tt.files {
				writeFile(t, rootfs, file, content, 0o644)
			}
			document := scanRoot(t, rootfs)
			assertPURLs(t, document, map[string]string{tt.name: tt.purl})
			if got := document.operatingSystem(); got != tt.os {
				t.Errorf("unexpected operating system: %q", got)
			}
		})
	}
}

func TestScanLeavesOpenWrtPackagesToCdxgen(t *testing.T) {
	for _, files := range []map[string]string{
		{"etc/os-release": "ID=\"openwrt\"\nVERSION_ID=\"25.12.3\"\n"},
		{"etc/os-release": "ID=immortalwrt\nID_LIKE=\"lede openwrt\"\n"},
		{"etc/os-release": "ID=lede\n", "etc/openwrt_release": "DISTRIB_ID='LEDE'\n"},
	} {
		rootfs := t.TempDir()
		writeFile(t, rootfs, "lib/apk/db/installed", "P:tool\nV:1.0-r1\nA:x86_64\n\n", 0o644)
		for file, content := range files {
			writeFile(t, rootfs, file, content, 0o644)
		}
		document := scanRoot(t, rootfs)
		assertPURLs(t, document, map[string]string{"tool": ""})
		if got := document.operatingSystem(); got != "none" {
			t.Errorf("unexpected operating system: %q", got)
		}
	}
}

// Trivy recognises these, in the last case by a file of Debian's alone, so the
// name in os-release does not count.
func TestScanKeepsTheNamesOfKnownDistros(t *testing.T) {
	rocky := scanRoot(t, rpmRootfs(t, "ID=rocky\nVERSION_ID=9.6\n", toolRPM))
	assertPURLs(t, rocky, map[string]string{"tool": "pkg:rpm/rocky/tool@1.0-1?arch=x86_64&distro=rocky-9.6"})
	if got := rocky.property("tool", "PkgType"); got != "rocky" {
		t.Errorf("unexpected PkgType: %q", got)
	}

	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/os-release", "ID=devuan\nID_LIKE=debian\nVERSION_ID=5\n", 0o644)
	writeFile(t, rootfs, "etc/debian_version", "12.9\n", 0o644)
	writeFile(t, rootfs, "var/lib/dpkg/status", "Package: tool\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: all\n\n", 0o644)
	devuan := scanRoot(t, rootfs)
	assertPURLs(t, devuan, map[string]string{"tool": "pkg:deb/debian/tool@1.0-1?arch=all&distro=debian-12.9"})
	if got := devuan.operatingSystem(); got != "debian 12.9" {
		t.Errorf("unexpected operating system: %q", got)
	}
}

// The entries are taken from images of Docker, less the fields that do not
// matter here. Images whose os-release has the ID of the distribution they are
// based on have packages that Docker built too, but other advisories.
func TestScanNamesPackagesOfDockerHardenedImages(t *testing.T) {
	const (
		docker = "Docker Hardened Images <dhi@docker.com>"
		apk    = "P:busybox\nV:1.37.0_git20261218-r39\nA:x86_64\no:busybox\nm:" + docker + "\n\n" +
			"P:make\nV:4.4.1-r4\nA:x86_64\no:make\nm:Runxi Yu <me@runxiyu.org>\n\n"
		dpkg = "Package: zlib1g\nStatus: install ok installed\nVersion: 1:1.3.dfsg+really1.3.1-1+deb13u1+dhi0\n" +
			"Source: zlib\nArchitecture: amd64\nMaintainer: " + docker + "\n\n" +
			"Package: libc6\nStatus: install ok installed\nVersion: 2.41-12+deb13u6\n" +
			"Source: glibc\nArchitecture: amd64\nMaintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>\n" +
			"Original-Maintainer: " + docker + "\n\n"
	)
	for name, tt := range map[string]struct {
		files map[string]string
		purls map[string]string
		os    string
	}{
		"Alpine": {
			map[string]string{
				"etc/os-release":       "ID=\"dhi\"\nID_LIKE=\"alpine\"\nVERSION_ID=\"3.24\"\n",
				"etc/apk/repositories": "https://dhi.io/apk/alpine/v3.24/main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.24/main\n",
				"lib/apk/db/installed": apk,
			},
			map[string]string{
				"busybox": "pkg:apk/dhi/busybox@1.37.0_git20261218-r39?arch=x86_64&distro=dhi-3.24",
				"make":    "pkg:apk/alpine/make@4.4.1-r4?arch=x86_64&distro=alpine-3.24",
			},
			"dhi 3.24",
		},
		"Debian": {
			map[string]string{
				"etc/os-release":      "ID=\"dhi\"\nID_LIKE=\"debian\"\nVERSION_ID=\"13\"\n",
				"etc/debian_version":  "13.8\n",
				"var/lib/dpkg/status": dpkg,
			},
			map[string]string{
				"zlib1g": "pkg:deb/dhi/zlib1g@1.3.dfsg%2Breally1.3.1-1%2Bdeb13u1%2Bdhi0?arch=amd64&distro=dhi-13&epoch=1",
				"libc6":  "pkg:deb/debian/libc6@2.41-12%2Bdeb13u6?arch=amd64&distro=debian-13.8",
			},
			"dhi 13",
		},
		"Debian without debian_version": {
			map[string]string{"etc/os-release": "ID=dhi\n", "var/lib/dpkg/status": dpkg},
			map[string]string{
				"zlib1g": "pkg:deb/dhi/zlib1g@1.3.dfsg%2Breally1.3.1-1%2Bdeb13u1%2Bdhi0?arch=amd64&distro=dhi&epoch=1",
				"libc6":  "pkg:deb/debian/libc6@2.41-12%2Bdeb13u6?arch=amd64&distro=debian",
			},
			"dhi",
		},
		"ID of Alpine": {
			map[string]string{
				"etc/os-release":       "ID=alpine\nVERSION_ID=3.23\n",
				"lib/apk/db/installed": apk,
			},
			map[string]string{
				"busybox": "pkg:apk/alpine/busybox@1.37.0_git20261218-r39?arch=x86_64&distro=3.23",
				"make":    "pkg:apk/alpine/make@4.4.1-r4?arch=x86_64&distro=3.23",
			},
			"alpine 3.23",
		},
	} {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			for file, content := range tt.files {
				writeFile(t, rootfs, file, content, 0o644)
			}
			document := scanRoot(t, rootfs)
			assertPURLs(t, document, tt.purls)
			if got := document.operatingSystem(); got != tt.os {
				t.Errorf("unexpected operating system: %q", got)
			}
		})
	}
}
