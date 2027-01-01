package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/spf13/cobra"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
	"github.com/aquasecurity/trivy/pkg/flag"
)

// The readers of malformed databases are patched in the slim build only, see
// overlay/patches/malformed-rpm-databases.patch.
func requirePatchedReaders(t *testing.T) {
	t.Helper()
	defer func() {
		if recover() != nil {
			t.Skip("the vendored go-rpmdb is not patched in this build")
		}
	}()
	pkg := rpmdb.PackageInfo{DirNames: []string{"/"}, DirIndexes: []int32{-1}, BaseNames: []string{"file"}}
	if _, err := pkg.InstalledFileNames(); err == nil {
		t.Fatal("a negative directory index is accepted")
	}
}

func testRPM(name string) rpmdb.PackageInfo {
	return rpmdb.PackageInfo{
		Name: name, Version: "1", Release: "1", Arch: "noarch", Vendor: "Fedora Project",
		DirNames: []string{"/opt/"}, DirIndexes: []int32{0}, BaseNames: []string{name}, FileFlags: []int32{0},
	}
}

// writeNDB writes an ndb rpm database. The blob at damaged has the given length
// in its header instead of its own.
func writeNDB(t *testing.T, dbPath string, damaged int, length uint32, blobs ...[]byte) {
	t.Helper()
	const slotCount = 4096/16 - 2
	words := func(values ...uint32) []byte {
		var data []byte
		for _, value := range values {
			data = binary.LittleEndian.AppendUint32(data, value)
		}
		return data
	}
	db := words(0x506d7052, 0, 1, 1, 0, 0, 0, 0)
	var body []byte
	for i := range uint32(slotCount) {
		if int(i) >= len(blobs) {
			db = append(db, words(0x746f6c53, 0, 0, 0)...)
			continue
		}
		blob := blobs[i]
		blobLength := uint32(len(blob))
		if int(i) == damaged {
			blobLength = length
		}
		// A tail of 12 bytes follows the blob, and blocks have 16 bytes.
		data := slices.Concat(words(0x53626c42, i+1, 0, blobLength), blob, make([]byte, 12))
		data = append(data, make([]byte, (16-len(data)%16)%16)...)
		db = append(db, words(0x746f6c53, i+1, uint32(4096+len(body))/16, uint32(len(data))/16)...)
		body = append(body, data...)
	}
	writeFile(t, filepath.Dir(dbPath), filepath.Base(dbPath), string(append(db, body...)), 0o644)
}

const bdbPageSize = 4096

// writeBDB writes a Berkeley DB rpm database: a metadata page, a hash page for
// each blob, and one overflow page with its content. The blobs must fit into a
// page. Damage, if set, changes the pages before they are written.
func writeBDB(t *testing.T, dbPath string, damage func(hashPage, overflowPage []byte), blobs ...[]byte) {
	t.Helper()
	order := binary.LittleEndian
	pages := make([][]byte, 1+2*len(blobs))
	for i := range pages {
		pages[i] = make([]byte, bdbPageSize)
		order.PutUint32(pages[i][8:], uint32(i))
	}
	meta := pages[0]
	order.PutUint32(meta[12:], 0x061561)
	order.PutUint32(meta[20:], bdbPageSize)
	meta[25] = 8
	order.PutUint32(meta[32:], uint32(len(pages)-1))
	for i, blob := range blobs {
		hashPage, overflowPage := pages[1+i], pages[1+len(blobs)+i]
		order.PutUint16(hashPage[20:], 2)
		hashPage[25] = 13
		order.PutUint16(hashPage[26:], bdbPageSize-20)
		order.PutUint16(hashPage[28:], bdbPageSize-12)
		hashPage[bdbPageSize-12] = 3
		order.PutUint32(hashPage[bdbPageSize-8:], uint32(1+len(blobs)+i))
		order.PutUint32(hashPage[bdbPageSize-4:], uint32(len(blob)))
		order.PutUint16(overflowPage[22:], uint16(len(blob)))
		overflowPage[25] = 7
		if copy(overflowPage[26:], blob) != len(blob) {
			t.Fatal("the blob does not fit into a page")
		}
		if damage != nil && i == 1 {
			damage(hashPage, overflowPage)
		}
	}
	writeFile(t, filepath.Dir(dbPath), filepath.Base(dbPath), string(bytes.Join(pages, nil)), 0o644)
}

// scannedBOM scans the root filesystem as the rootfs command does.
func scannedBOM(t *testing.T, rootfs string) *cyclonedx.BOM {
	t.Helper()
	output := filepath.Join(t.TempDir(), "bom.json")
	globalFlags := flag.NewGlobalFlagGroup()
	cmd := newRootCommand(globalFlags)
	cmd.AddGroup(&cobra.Group{ID: groupScanning})
	cmd.AddCommand(newRootfsCommand(globalFlags))
	cmd.SetArgs([]string{"rootfs", "--quiet", "--output", output, rootfs})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan: %v", err)
	}
	f, err := os.Open(output)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bom := new(cyclonedx.BOM)
	if err := cyclonedx.NewBOMDecoder(f, cyclonedx.BOMFileFormatJSON).Decode(bom); err != nil {
		t.Fatal(err)
	}
	return bom
}

// scannedFiles returns the installed files of each package in the root
// filesystem.
func scannedFiles(t *testing.T, rootfs string) map[string][]string {
	t.Helper()
	bom := scannedBOM(t, rootfs)
	files := make(map[string][]string)
	if bom.Components == nil {
		return files
	}
	for _, component := range *bom.Components {
		if component.PackageURL == "" {
			continue
		}
		files[component.Name] = nil
		for _, property := range *component.Properties {
			if strings.HasSuffix(property.Name, ":"+propertyInstalledFile) {
				files[component.Name] = append(files[component.Name], property.Value)
			}
		}
	}
	return files
}

// The walk lists a directory before it reads the files in it.
func TestWalkSkipsVanishedFiles(t *testing.T) {
	requirePatchedReaders(t)
	rootfs := t.TempDir()
	for _, name := range []string{"a", "b", "c", "d/e", "f"} {
		writeFile(t, rootfs, name, name, 0o644)
	}
	var walked []string
	err := walker.NewFS().Walk(rootfs, walker.Option{}, func(filePath string, _ os.FileInfo, opener analyzer.Opener) error {
		switch filePath {
		case "a":
			for _, name := range []string{"b", "d"} {
				if err := os.RemoveAll(filepath.Join(rootfs, name)); err != nil {
					return err
				}
			}
		case "c": // gone between the lookup and the opening of the file
			if err := os.Remove(filepath.Join(rootfs, "c")); err != nil {
				return err
			}
		}
		file, err := opener()
		if err != nil {
			return fmt.Errorf("unable to open %s: %w", filePath, err)
		}
		walked = append(walked, filePath)
		return file.Close()
	})
	if err != nil || !slices.Equal(walked, []string{"a", "f"}) {
		t.Errorf("walked %q, error %v", walked, err)
	}
	if err := walker.NewFS().Walk(filepath.Join(rootfs, "missing"), walker.Option{}, nil); err == nil {
		t.Error("expected an error for a missing root directory")
	}
}

func TestScanSurvivesMalformedRPMDatabases(t *testing.T) {
	requirePatchedReaders(t)
	first, last := rpmHeader(testRPM("first")), rpmHeader(testRPM("last"))
	sound := rpmHeader(testRPM("bad"))

	withFiles := func(change func(pkg *rpmdb.PackageInfo)) []byte {
		pkg := testRPM("bad")
		change(&pkg)
		return rpmHeader(pkg)
	}
	header := func(entries, dataLength uint32, index []uint32, data string) []byte {
		encoded := binary.BigEndian.AppendUint32(nil, entries)
		encoded = binary.BigEndian.AppendUint32(encoded, dataLength)
		for _, value := range index {
			encoded = binary.BigEndian.AppendUint32(encoded, value)
		}
		return append(encoded, data...)
	}
	const nameTag = rpmdb.RPMTAG_NAME
	for name, tt := range map[string]struct {
		header []byte
		// kept is set when the package is reported, without its files.
		kept bool
	}{
		"negative directory index": {withFiles(func(pkg *rpmdb.PackageInfo) { pkg.DirIndexes = []int32{-1} }), true},
		"large directory index":    {withFiles(func(pkg *rpmdb.PackageInfo) { pkg.DirIndexes = []int32{1} }), true},
		"empty header":             {nil, false},
		"truncated header":         {sound[:40], false},
		"more entries than data":   {header(0x7fffffff, 4, []uint32{nameTag, rpmdb.RPM_STRING_TYPE, 0, 1}, "bad\x00"), false},
		"more strings than data":   {header(1, 1004, []uint32{nameTag, rpmdb.RPM_STRING_ARRAY_TYPE, 0, 0xffffffff}, "bad\x00"+strings.Repeat("x", 1000)), false},
		"empty region": {header(2, 32, []uint32{63, rpmdb.RPM_BIN_TYPE, 16, 16, nameTag, rpmdb.RPM_STRING_TYPE, 0, 1},
			"bad\x00"+strings.Repeat("\x00", 12)+string(header(63, rpmdb.RPM_BIN_TYPE, []uint32{0, 16}, ""))), false},
	} {
		t.Run(name, func(t *testing.T) {
			for file, write := range map[string]func(dbPath string){
				"Packages.db": func(dbPath string) { writeNDB(t, dbPath, -1, 0, first, tt.header, last) },
				"Packages":    func(dbPath string) { writeBDB(t, dbPath, nil, first, tt.header, last) },
			} {
				rootfs := t.TempDir()
				writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
				write(filepath.Join(rootfs, "var", "lib", "rpm", file))
				assertSoundPackages(t, file, scannedFiles(t, rootfs), tt.kept)
			}
		})
	}

	order := binary.LittleEndian
	for name, damage := range map[string]func(hashPage, overflowPage []byte){
		"entry outside the page": func(hashPage, _ []byte) { order.PutUint16(hashPage[28:], 65000) },
		"entry at the page end": func(hashPage, _ []byte) {
			order.PutUint16(hashPage[28:], bdbPageSize-4)
			hashPage[bdbPageSize-4] = 3
		},
		"too many entries":       func(hashPage, _ []byte) { order.PutUint16(hashPage[20:], 30000) },
		"no overflow page":       func(_, overflowPage []byte) { overflowPage[25] = 13 },
		"cycle":                  func(_, overflowPage []byte) { copy(overflowPage[16:20], overflowPage[8:12]) },
		"content after the page": func(_, overflowPage []byte) { order.PutUint16(overflowPage[22:], 65000) },
	} {
		t.Run("Berkeley DB "+name, func(t *testing.T) {
			rootfs := t.TempDir()
			writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
			writeBDB(t, filepath.Join(rootfs, "var", "lib", "rpm", "Packages"), damage, first, sound, last)
			assertSoundPackages(t, "Packages", scannedFiles(t, rootfs), false)
		})
	}
	t.Run("ndb blob length", func(t *testing.T) {
		rootfs := t.TempDir()
		writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
		writeNDB(t, filepath.Join(rootfs, "var", "lib", "rpm", "Packages.db"), 1, 0xffffffff, first, sound, last)
		assertSoundPackages(t, "Packages.db", scannedFiles(t, rootfs), false)
	})
	t.Run("directory name repeated for many files", func(t *testing.T) {
		rootfs := t.TempDir()
		writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
		bomb := withFiles(func(pkg *rpmdb.PackageInfo) {
			const files = 20_000
			pkg.DirNames = []string{"/" + strings.Repeat("d", 100_000) + "/"}
			pkg.BaseNames = slices.Repeat([]string{"f"}, files)
			pkg.DirIndexes, pkg.FileFlags = make([]int32, files), make([]int32, files)
		})
		writeNDB(t, filepath.Join(rootfs, "var", "lib", "rpm", "Packages.db"), -1, 0, first, bomb, last)
		assertSoundPackages(t, "Packages.db", scannedFiles(t, rootfs), true)
	})
}

func assertSoundPackages(t *testing.T, file string, files map[string][]string, badKept bool) {
	t.Helper()
	for _, name := range []string{"first", "last"} {
		if got := files[name]; !slices.Equal(got, []string{"/opt/" + name}) {
			t.Errorf("%s: unexpected files of %s: %q", file, name, got)
		}
	}
	got, kept := files["bad"]
	if kept != badKept || len(got) != 0 {
		t.Errorf("%s: malformed package reported: %v, files: %d", file, kept, len(got))
	}
}
