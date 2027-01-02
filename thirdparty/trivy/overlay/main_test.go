package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeTree writes files below dir, creating their directories.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readOverlay(t *testing.T, file string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var overlay struct{ Replace map[string]string }
	if err := json.Unmarshal(data, &overlay); err != nil {
		t.Fatal(err)
	}
	return overlay.Replace
}

func TestRunWritesTheOverlay(t *testing.T) {
	dir := t.TempDir()
	vendor, source, out := filepath.Join(dir, "vendor"), filepath.Join(dir, "overlay"), filepath.Join(dir, "out")
	writeTree(t, vendor, map[string]string{
		"modules.txt":              "",
		"example.com/demo/demo.go": original,
		"example.com/heavy/a.go":   "package heavy",
		"example.com/heavy/b.go":   "package heavy",
		"example.com/mixed/big.go": "package mixed",
		"example.com/mixed/ok.go":  "package mixed",
	})
	writeTree(t, source, map[string]string{
		"patches/demo.patch":                 patchText,
		"packages/example.com/heavy/a.go":    "package heavy",
		"packages/example.com/heavy/stub.go": "package heavy",
		"_files/example.com/mixed/big.go":    "package mixed",
	})
	if err := run(vendor, source, out); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		filepath.Join(vendor, "example.com/demo/demo.go"):  filepath.Join(out, "files/example.com/demo/demo.go"),
		filepath.Join(vendor, "example.com/heavy/a.go"):    filepath.Join(source, "packages/example.com/heavy/a.go"),
		filepath.Join(vendor, "example.com/heavy/b.go"):    "",
		filepath.Join(vendor, "example.com/heavy/stub.go"): filepath.Join(source, "packages/example.com/heavy/stub.go"),
		filepath.Join(vendor, "example.com/mixed/big.go"):  filepath.Join(source, "_files/example.com/mixed/big.go"),
	}
	got := readOverlay(t, filepath.Join(out, "overlay.json"))
	if len(got) != len(want) {
		t.Errorf("got %d replacements, want %d: %v", len(got), len(want), got)
	}
	for file, replacement := range want {
		if r, ok := got[file]; !ok || r != replacement {
			t.Errorf("%s is replaced by %q, want %q", file, r, replacement)
		}
	}
}

func TestRunRejectsReplacementsWithoutATarget(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"package":       {map[string]string{"packages/example.com/gone/a.go": "package gone"}, "not vendored"},
		"file":          {map[string]string{"_files/example.com/demo/gone.go": "package demo"}, "not vendored"},
		"patched twice": {map[string]string{"patches/1.patch": patchText, "patches/2.patch": patchText}, "already replaced"},
		"nothing":       {nil, "no replacements"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeTree(t, dir, map[string]string{"vendor/modules.txt": "", "vendor/example.com/demo/demo.go": original})
			writeTree(t, filepath.Join(dir, "overlay"), c.files)
			err := run(filepath.Join(dir, "vendor"), filepath.Join(dir, "overlay"), filepath.Join(dir, "out"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got error %v, want one with %q", err, c.want)
			}
		})
	}
}

// TestLinkedModules compares the modules of the slim build with modules.txt, so
// that a Trivy upgrade cannot link a new dependency unnoticed. It also checks
// that every replaced package is still imported. `make modules` rewrites the
// list.
func TestLinkedModules(t *testing.T) {
	overlayFile, err := filepath.Abs("../.overlay/overlay.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(overlayFile); err != nil {
		t.Skip("no overlay; run `make test`")
	}
	cmd := exec.Command("go", "list", "-mod=vendor", "-overlay="+overlayFile, "-deps",
		"-f", "{{.ImportPath}} {{with .Module}}{{.Path}}{{end}}", ".")
	cmd.Dir = ".."
	// The dependencies differ a little between platforms.
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string]bool{}
	var modules []string
	for line := range strings.Lines(string(output)) {
		pkg, module, _ := strings.Cut(strings.TrimSpace(line), " ")
		packages[pkg] = true
		if module != "" && module != "trivy-cdxgen" {
			modules = append(modules, module)
		}
	}
	slices.Sort(modules)
	modules = slices.Compact(modules)

	if os.Getenv("UPDATE_MODULES") != "" {
		if err := os.WriteFile("modules.txt", []byte(strings.Join(modules, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := os.ReadFile("modules.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Fields(string(listed))
	for _, module := range modules {
		if !slices.Contains(want, module) {
			t.Errorf("%s is linked but not listed in modules.txt", module)
		}
	}
	for _, module := range want {
		if !slices.Contains(modules, module) {
			t.Errorf("%s is listed in modules.txt but not linked", module)
		}
	}

	for _, root := range []string{"packages", "_files"} {
		err := walkGoFiles(root, func(rel, _ string) error {
			if pkg := filepath.ToSlash(filepath.Dir(rel)); !packages[pkg] {
				t.Errorf("overlay/%s replaces %s, which nothing imports", root, pkg)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
