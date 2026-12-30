package analyzer

import (
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/memsafe"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// memorySafetyFindings runs the memory-safety inventory over the analysed
// module's own code. Two kinds of file feed it: the typed syntax the loader
// returned, and the hand-written files that import "C", which are parsed and
// type-checked separately because what the loader parses of a cgo package is
// generated cache files with cgo on, and nothing at all with cgo off.
func (a *Analyzer) memorySafetyFindings(pkgs []*packages.Package, moduleRoot string) ([]model.MemorySafetyFinding, string) {
	files := a.memorySafetySources(pkgs, moduleRoot)
	findings, err := memsafe.Run(files, moduleRoot)
	if err != nil {
		return nil, err.Error()
	}
	return findings, ""
}

// memorySafetySources assembles the files the inventory reads, one entry per
// file path, typed syntax first and textual cgo files after it.
func (a *Analyzer) memorySafetySources(pkgs []*packages.Package, moduleRoot string) []memsafe.SourceFile {
	var files []memsafe.SourceFile
	seen := map[string]bool{}
	known := map[string]bool{}
	add := func(sf memsafe.SourceFile) {
		if sf.File == nil || seen[sf.Path] {
			return
		}
		seen[sf.Path] = true
		files = append(files, sf)
	}
	for _, pkg := range pkgs {
		for _, group := range [][]string{pkg.GoFiles, pkg.CompiledGoFiles, pkg.OtherFiles, pkg.IgnoredFiles} {
			for _, path := range group {
				known[path] = true
			}
		}
		for _, syntax := range pkg.Syntax {
			if syntax == nil {
				continue
			}
			// The registered file name, not the position: the //line
			// directives of cgo-generated files make Position report the
			// hand-written file, while the registered name stays the build
			// cache path the loader actually parsed.
			tokenFile := a.fset.File(syntax.Pos())
			if tokenFile == nil {
				continue
			}
			path := tokenFile.Name()
			// What the loader parsed of a cgo package is generated cache
			// files, which are derived output and never reportable; the
			// textual read below supplies the hand-written file instead.
			if !a.reportableSource(path) {
				continue
			}
			add(memsafe.SourceFile{Path: path, PkgPath: pkg.PkgPath, Fset: a.fset, File: syntax, Info: pkg.TypesInfo})
		}
		for _, group := range [][]string{pkg.GoFiles, pkg.IgnoredFiles} {
			for _, path := range group {
				if !strings.HasSuffix(path, ".go") || seen[path] || !a.reportableSource(path) {
					continue
				}
				data, err := a.options.overlay.ReadFile(path)
				if err != nil || !importsC(data) {
					continue
				}
				if sf, ok := memsafe.ReadCgoFile(path, pkg.PkgPath, a.options.overlay); ok {
					add(sf)
				}
			}
		}
	}
	// A package whose files all import "C" does not load at all with cgo
	// off, so the loader hands back no file list for it and the walk above
	// never saw it. The module walk is the same fallback the cgo evidence
	// collector uses: every .go file the loader never mentioned that imports
	// "C" is read textually, from the analysed module's own tree.
	_ = filepath.WalkDir(moduleRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			if path == moduleRoot {
				return nil
			}
			name := entry.Name()
			if name == ".git" || name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			// A nested module gets its own run; reading it here would report
			// its packages twice.
			if fileExists(filepath.Join(path, "go.mod"), a.options.overlay) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(path, ".go") || known[path] || seen[path] {
			return nil
		}
		if !a.reportableSource(path) {
			return nil
		}
		if sf, ok := memsafe.ReadCgoFile(path, modulePackagePath(path, moduleRoot), a.options.overlay); ok {
			add(sf)
		}
		return nil
	})
	return files
}

// modulePackagePath guesses the package path of a file the loader never
// mentioned, from its directory under the module root. An empty module root
// leaves the attribution to the walk's caller.
func modulePackagePath(path, moduleRoot string) string {
	rel, err := filepath.Rel(moduleRoot, filepath.Dir(path))
	if err != nil || rel == "." {
		return ""
	}
	return rel
}
