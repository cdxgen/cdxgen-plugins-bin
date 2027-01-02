package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Links that lead through other links used to be followed again for each file.
func TestLinksAreResolvedOnce(t *testing.T) {
	const files, chain = 2000, 30
	target := t.TempDir()
	writeFile(t, target, "t/bin/tool", "", 0o755)
	writeFile(t, target, "a/file", "", 0o644)
	for i := range chain {
		next := "t"
		if i < chain-1 {
			next = fmt.Sprint("l", i+1)
		}
		symlink(t, "/"+strings.Repeat("a/../", 150)+next, filepath.Join(target, fmt.Sprint("l", i)))
	}
	rootfs := newRootFilesystem(target)
	for i := range files {
		rootfs.isExecutable(fmt.Sprintf("/l0/bin/f%d", i))
	}
	if !rootfs.isExecutable("/l0/bin/tool") {
		t.Error("the command behind the links is not found")
	}
	if used, once := maxPathLookups-rootfs.lookups, chain*(2*150+2); used > once+3*files {
		t.Errorf("%d path lookups for %d files", used, files)
	}
}

func TestPathLookupsAreLimited(t *testing.T) {
	output := captureWarnings(t)
	target := t.TempDir()
	writeFile(t, target, "bin/tool", "", 0o755)
	rootfs := newRootFilesystem(target)
	rootfs.lookups = 10
	for range 100 {
		rootfs.isExecutable("/bin/tool")
	}
	if rootfs.lookups != 0 || rootfs.isExecutable("/bin/tool") {
		t.Errorf("%d lookups are left", rootfs.lookups)
	}
	if got := output.String(); strings.Count(got, "\n") != 1 || !strings.HasPrefix(got, "cdxgen-warning: path-lookup-limit ") {
		t.Errorf("unexpected warnings: %q", got)
	}
}

// Linux follows 40 links in one path. The order of the lookups must not matter.
func TestLinkLimit(t *testing.T) {
	target := t.TempDir()
	writeFile(t, target, "file", "", 0o755)
	const last = 60
	for i := 1; i <= last; i++ {
		next := "file"
		if i > 1 {
			next = fmt.Sprint("l", i-1)
		}
		symlink(t, next, filepath.Join(target, fmt.Sprint("l", i)))
	}
	check := func(rootfs *rootFilesystem, i int) {
		t.Helper()
		_, _, err := rootfs.stat(fmt.Sprint("/l", i), true)
		if i <= maxLinks && err != nil || i > maxLinks && !errors.Is(err, errTooManyLinks) {
			t.Errorf("%d links: %v", i, err)
		}
	}
	up, down := newRootFilesystem(target), newRootFilesystem(target)
	for i := 1; i <= last; i++ {
		check(up, i)
		check(down, last+1-i)
		check(newRootFilesystem(target), i)
	}
}

// Thousands of entries for one package made the scan read its list each time.
func TestDpkgFileListsAreReadOnce(t *testing.T) {
	target := t.TempDir()
	const list = "0123  usr/bin/tool\n"
	writeFile(t, target, "var/lib/dpkg/info/a.md5sums", list, 0o644)
	lists := newDpkgFileLists(newRootFilesystem(target))
	const count = 1000
	for range count {
		if files := lists.packageFiles("a", "amd64"); !slices.Equal(files, []string{"/usr/bin/tool"}) {
			t.Fatalf("unexpected files: %q", files)
		}
	}
	if read := maxDpkgListBytes - lists.unread; read != int64(len(list)) {
		t.Errorf("read %d bytes", read)
	}
	if listed := maxListedFiles - lists.budget.files; listed != count {
		t.Errorf("%d files are counted", listed)
	}
}

func TestDpkgFileListsAreLimited(t *testing.T) {
	target := t.TempDir()
	for _, name := range []string{"a", "b"} {
		writeFile(t, target, "var/lib/dpkg/info/"+name+".md5sums", "0123  usr/bin/"+name+"\n", 0o644)
	}
	writeFile(t, target, "var/lib/dpkg/info/large.md5sums", "", 0o644)
	if err := os.Truncate(filepath.Join(target, "var/lib/dpkg/info/large.md5sums"), maxDpkgListSize+1); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		packages []string
		limit    func(*dpkgFileLists)
	}{
		"size of a list":  {[]string{"a", "large"}, func(*dpkgFileLists) {}},
		"size of all":     {[]string{"a", "b"}, func(l *dpkgFileLists) { l.unread = 20 }},
		"number of files": {[]string{"a", "b"}, func(l *dpkgFileLists) { l.budget.files = 1 }},
		"repeated list":   {[]string{"a", "a"}, func(l *dpkgFileLists) { l.budget.files = 1 }},
	} {
		t.Run(name, func(t *testing.T) {
			output := captureWarnings(t)
			lists := newDpkgFileLists(newRootFilesystem(target))
			test.limit(lists)
			if files := lists.packageFiles(test.packages[0], "all"); len(files) != 1 {
				t.Errorf("unexpected files: %q", files)
			}
			if files := lists.packageFiles(test.packages[1], "all"); len(files) != 0 {
				t.Errorf("unexpected files over the limit: %q", files)
			}
			if got := output.String(); !strings.HasPrefix(got, "cdxgen-warning: package-files-missing ") {
				t.Errorf("unexpected warnings: %q", got)
			}
		})
	}
}
