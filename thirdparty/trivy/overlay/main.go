// Command overlay writes a `go build -overlay` file that leaves the parts of
// Trivy out of the build that trivy-cdxgen never runs. It reads three
// directories:
//
//   - packages/<import path> holds a replacement for a whole vendored package;
//   - _files/<import path>/<file>.go holds a replacement for one vendored file;
//   - patches/*.patch are unified diffs for files that are mostly kept.
//
// It fails when a package or file to replace is not vendored, or when a patch
// no longer matches. The compiler checks the rest: a replacement that lacks a
// name the remaining code uses does not build. The vendor directory itself is
// left untouched.
//
// Go refuses overlays for files under GOMODCACHE, which is why the build
// vendors its dependencies first; see the Makefile.
//
//	go mod vendor
//	go run ./overlay
//	go build -mod=vendor -overlay=.overlay/overlay.json .
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	vendorDir := flag.String("vendor", "vendor", "vendor directory produced by `go mod vendor`")
	sourceDir := flag.String("source", "overlay", "directory with the replacements and patches")
	outDir := flag.String("out", ".overlay", "output directory for the patched files and overlay.json")
	flag.Parse()
	if err := run(*vendorDir, *sourceDir, *outDir); err != nil {
		fmt.Fprintln(os.Stderr, "overlay:", err)
		os.Exit(1)
	}
}

// replacements maps the path of a vendored file to the path of the file that
// takes its place. An empty value leaves the file out of the build.
type replacements map[string]string

func (r replacements) add(vendored, replacement string) error {
	if prev, ok := r[vendored]; ok {
		return fmt.Errorf("%s is already replaced by %q", vendored, prev)
	}
	r[vendored] = replacement
	return nil
}

func run(vendorDir, sourceDir, outDir string) error {
	if _, err := os.Stat(filepath.Join(vendorDir, "modules.txt")); err != nil {
		return fmt.Errorf("%s is not a vendor directory; run `go mod vendor` first: %w", vendorDir, err)
	}
	if err := os.RemoveAll(outDir); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	replace := replacements{}
	for _, step := range []func(replacements, string, string, string) error{replacePackages, replaceFiles, applyPatches} {
		if err := step(replace, vendorDir, sourceDir, outDir); err != nil {
			return err
		}
	}
	if len(replace) == 0 {
		return fmt.Errorf("%s holds no replacements", sourceDir)
	}

	data, err := json.MarshalIndent(struct{ Replace map[string]string }{replace}, "", "  ")
	if err != nil {
		return err
	}
	overlayFile := filepath.Join(outDir, "overlay.json")
	if err := os.WriteFile(overlayFile, append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("overlay: %d files replaced -> %s\n", len(replace), overlayFile)
	return nil
}

// replacePackages swaps every Go file of a vendored package for the files of
// the same directory under packages.
func replacePackages(replace replacements, vendorDir, sourceDir, _ string) error {
	root := filepath.Join(sourceDir, "packages")
	packages := map[string][]string{}
	err := walkGoFiles(root, func(rel, file string) error {
		packages[filepath.Dir(rel)] = append(packages[filepath.Dir(rel)], file)
		return nil
	})
	if err != nil {
		return err
	}
	for pkg, files := range packages {
		vendored, err := filepath.Glob(filepath.Join(vendorDir, pkg, "*.go"))
		if err != nil {
			return err
		}
		if len(vendored) == 0 {
			return fmt.Errorf("%s is replaced but not vendored", filepath.ToSlash(pkg))
		}
		for _, file := range vendored {
			if err := replace.add(file, ""); err != nil {
				return err
			}
		}
		for _, file := range files {
			// The replacement may have the name of a file it replaces.
			replace[filepath.Join(vendorDir, pkg, filepath.Base(file))] = file
		}
	}
	return nil
}

// replaceFiles swaps single files and keeps the rest of their package.
func replaceFiles(replace replacements, vendorDir, sourceDir, _ string) error {
	return walkGoFiles(filepath.Join(sourceDir, "_files"), func(rel, file string) error {
		vendored := filepath.Join(vendorDir, rel)
		if _, err := os.Stat(vendored); err != nil {
			return fmt.Errorf("%s is replaced but not vendored: %w", filepath.ToSlash(rel), err)
		}
		return replace.add(vendored, file)
	})
}

// applyPatches writes patched copies of the files the diffs name to outDir.
func applyPatches(replace replacements, vendorDir, sourceDir, outDir string) error {
	patchFiles, err := filepath.Glob(filepath.Join(sourceDir, "patches", "*.patch"))
	if err != nil {
		return err
	}
	for _, patchFile := range patchFiles {
		text, err := os.ReadFile(patchFile)
		if err != nil {
			return err
		}
		filePatches, err := parsePatch(string(text))
		if err != nil {
			return fmt.Errorf("%s: %w", patchFile, err)
		}
		for _, fp := range filePatches {
			vendored := filepath.Join(vendorDir, filepath.FromSlash(fp.path))
			original, err := os.ReadFile(vendored)
			if err != nil {
				return fmt.Errorf("%s: %w", patchFile, err)
			}
			patched, err := fp.apply(string(original))
			if err != nil {
				return fmt.Errorf("%s: %w", patchFile, err)
			}
			target := filepath.Join(outDir, "files", filepath.FromSlash(fp.path))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(target, []byte(patched), 0o644); err != nil {
				return err
			}
			if err := replace.add(vendored, target); err != nil {
				return fmt.Errorf("%s: %w", patchFile, err)
			}
		}
	}
	return nil
}

// walkGoFiles calls fn with the path of every Go file under root, relative to
// root and as is. A root that does not exist has no files.
func walkGoFiles(root string, fn func(rel, file string) error) error {
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(file, ".go") {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		return fn(rel, file)
	})
}
