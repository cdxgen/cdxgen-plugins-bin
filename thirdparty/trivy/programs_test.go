package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// goPrograms returns the values of the FilePath property of every Go module. It
// fails when a module of the same program is listed twice.
func goPrograms(t *testing.T, bom *cyclonedx.BOM) map[string][]string {
	t.Helper()
	programs := make(map[string][]string)
	for _, component := range *bom.Components {
		if !strings.HasPrefix(component.PackageURL, "pkg:golang/") {
			continue
		}
		var files []string
		for _, property := range *component.Properties {
			if strings.HasSuffix(property.Name, ":FilePath") {
				files = append(files, property.Value)
			}
		}
		if len(files) != 1 {
			t.Errorf("%s has the files %v, want one", component.Name, files)
			continue
		}
		if slices.Contains(programs[component.Name], files[0]) {
			t.Errorf("%s is listed twice for %s", component.Name, files[0])
		}
		programs[component.Name] = append(programs[component.Name], files[0])
	}
	for name := range programs {
		slices.Sort(programs[name])
	}
	return programs
}

func TestGoModulesOfPackagedPrograms(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The test itself is a Go program with modules.
	program, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	rpm := rpmdb.PackageInfo{
		Name: "tool", Version: "1", Release: "1", Arch: "x86_64", Vendor: "Fedora Project",
		DirNames: []string{"/usr/bin/"}, DirIndexes: []int32{0, 0}, BaseNames: []string{"copy", "tool"}, FileFlags: []int32{0, 0},
	}
	for name, install := range map[string]func(rootfs string){
		"dpkg": func(rootfs string) {
			writeFile(t, rootfs, "etc/debian_version", "13.1\n", 0o644)
			writeFile(t, rootfs, "var/lib/dpkg/status", "Package: tool\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n", 0o644)
			writeFile(t, rootfs, "var/lib/dpkg/info/tool.md5sums", "0  usr/bin/copy\n0  usr/bin/tool\n", 0o644)
		},
		"status.d": func(rootfs string) {
			writeFile(t, rootfs, "etc/debian_version", "13.1\n", 0o644)
			writeFile(t, rootfs, "var/lib/dpkg/status.d/tool", "Package: tool\nVersion: 1\nArchitecture: amd64\n", 0o644)
			writeFile(t, rootfs, "var/lib/dpkg/status.d/tool.md5sums", "0  usr/bin/copy\n0  usr/bin/tool\n", 0o644)
		},
		"rpm": func(rootfs string) {
			writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
			writeRPMDB(t, rootfs, rpm)
		},
		"apk": func(rootfs string) {
			writeFile(t, rootfs, "etc/alpine-release", "3.23.0\n", 0o644)
			writeFile(t, rootfs, "lib/apk/db/installed", "P:tool\nV:1-r0\nA:x86_64\nF:usr/bin\nR:copy\nR:tool\n\n", 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			install(rootfs)
			writeFile(t, rootfs, "usr/bin/copy", string(program), 0o755)
			writeFile(t, rootfs, "usr/bin/tool", string(program), 0o755)
			bom := scannedBOM(t, rootfs)
			if _, ok := packageDependencies(bom)["tool@1"]; !ok && name != "rpm" && name != "apk" {
				t.Error("the package is missing")
			}
			programs := goPrograms(t, bom)
			want := "[usr/bin/copy usr/bin/tool]"
			for _, module := range []string{"stdlib", "github.com/spf13/cobra"} {
				if got := fmt.Sprint(programs[module]); got != want {
					t.Errorf("%s is in %s, want %s", module, got, want)
				}
			}
		})
	}
}

func TestPackageDoesNotDependOnItself(t *testing.T) {
	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/alpine-release", "3.23.0\n", 0o644)
	writeFile(t, rootfs, "lib/apk/db/installed", "P:python\nV:1-r0\nA:x86_64\nD:so:libpython.so libz\np:so:libpython.so=1\n\nP:libz\nV:1-r0\nA:x86_64\n\n", 0o644)
	bom := scannedBOM(t, rootfs)
	assertDependencies(t, packageDependencies(bom), map[string][]string{"libz@1-r0": {}, "python@1-r0": {"libz@1-r0"}})
	// Nothing else needs the package, so the operating system contains it.
	refs := make(map[string]string)
	for _, component := range *bom.Components {
		refs[component.BOMRef] = component.Name
	}
	for _, dependency := range *bom.Dependencies {
		if refs[dependency.Ref] != "alpine" {
			continue
		}
		if dependency.Dependencies == nil || len(*dependency.Dependencies) != 1 || refs[(*dependency.Dependencies)[0]] != "python" {
			t.Errorf("the operating system contains %v", dependency.Dependencies)
		}
	}
}

// TestMain runs the wrapper itself when a test starts this program with
// RUN_WRAPPER set.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_WRAPPER") != "" {
		main()
	}
	os.Exit(m.Run())
}

func TestTemporaryFilesAreRemoved(t *testing.T) {
	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
	writeRPMDB(t, rootfs, rpmdb.PackageInfo{Name: "tool", Version: "1", Release: "1", Arch: "noarch"})
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, args ...string) (*exec.Cmd, func()) {
		t.Helper()
		temporary := t.TempDir()
		// The directory of a scan that runs at the same time.
		writeFile(t, temporary, "trivy-other/file", "", 0o644)
		cmd := exec.Command(executable, args...)
		cmd.Env = append(os.Environ(), "RUN_WRAPPER=1", "TMPDIR="+temporary, "TMP="+temporary, "TEMP="+temporary)
		return cmd, func() {
			t.Helper()
			entries, err := os.ReadDir(temporary)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "trivy-other" {
				t.Errorf("the temporary directory has %v", entries)
			}
			if _, err := os.Stat(filepath.Join(temporary, "trivy-other", "file")); err != nil {
				t.Error(err)
			}
		}
	}

	t.Run("finished scan", func(t *testing.T) {
		cmd, check := start(t, "rootfs", "--output", filepath.Join(t.TempDir(), "bom.json"), rootfs)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		check()
	})
	t.Run("failed scan", func(t *testing.T) {
		cmd, check := start(t, "rootfs", "--output", filepath.Join(t.TempDir(), "absent", "bom.json"), rootfs)
		if output, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("the scan did not fail: %s", output)
		}
		check()
	})
	t.Run("stopped scan", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("a process cannot be sent SIGTERM")
		}
		// The output is a full pipe that nobody reads, so the scan cannot finish.
		pipe := filepath.Join(t.TempDir(), "pipe")
		if output, err := exec.Command("mkfifo", pipe).CombinedOutput(); err != nil {
			t.Skipf("mkfifo: %v: %s", err, output)
		}
		filled, err := os.OpenFile(pipe, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer filled.Close()
		// Go has no deadlines for a pipe on macOS, where the write fails instead.
		if err := filled.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil && !errors.Is(err, os.ErrNoDeadline) {
			t.Fatal(err)
		}
		if _, err := filled.Write(make([]byte, 4<<20)); !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, syscall.EAGAIN) {
			t.Fatalf("the pipe is not full: %v", err)
		}
		cmd, check := start(t, "rootfs", "--debug", "--output", pipe, rootfs)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() && !strings.Contains(scanner.Text(), "temp directory") {
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		for scanner.Scan() {
		}
		_ = cmd.Wait()
		if status := cmd.ProcessState.ExitCode(); status != 128+int(syscall.SIGTERM) {
			t.Errorf("the exit status is %d", status)
		}
		check()
	})
}
