package analyzer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
)

// plannedModule is one module to load, with the GOWORK value its load needs;
// an empty value leaves the environment as it is.
type plannedModule struct {
	dir    string
	goWork string
}

// modulePlan says how to analyse a directory. With modules listed, each is
// loaded on its own and the reports are merged. Without, the directory is
// loaded once, with goWork.
type modulePlan struct {
	modules       []plannedModule
	goWork        string
	workspaceUses int
	diagnostics   []model.Diagnostic
}

// planModules finds the modules under root: the module at root, the modules the
// go.work at root uses below root, and every other module below root. The
// analysed tree is only read.
//
// With explicit patterns, a root that has a go.mod or go.work is loaded once,
// as the patterns are relative to it.
func planModules(options Options, root string) (modulePlan, error) {
	defaultPattern := len(options.Patterns) == 1 && options.Patterns[0] == "./..."
	files := options.overlay
	hasGoMod := fileExists(filepath.Join(root, "go.mod"), files)
	hasGoWork := fileExists(filepath.Join(root, "go.work"), files)
	if !defaultPattern && (hasGoMod || hasGoWork) {
		return modulePlan{}, nil
	}
	scan, err := scanGoModules(root, files)
	if err != nil {
		return modulePlan{}, err
	}
	plan := modulePlan{diagnostics: scan.diagnostics}
	// An analyst who set GOWORK chose the workspace, and keeps it.
	manageGoWork := defaultPattern && os.Getenv("GOWORK") == ""
	dirs := scan.dirs
	if defaultPattern && hasGoWork {
		workspace := readWorkspace(filepath.Join(root, "go.work"), files)
		plan.workspaceUses = len(workspace.uses)
		for _, used := range workspace.uses {
			switch {
			case !isWithin(resolvedPath(root), resolvedPath(used)):
				plan.diagnostics = append(plan.diagnostics, model.Diagnostic{Kind: "workspace", Message: fmt.Sprintf("go.work uses %s, which is outside the analysed directory and was not analysed", used)})
			case fileExists(filepath.Join(used, "go.mod"), files):
				dirs = append(dirs, used)
			}
		}
	}
	dirs = uniqueDirs(dirs)
	if len(dirs) == 0 {
		if len(scan.ignored) > 0 && !hasGoWork && enclosingFile(root, "go.mod", files) == "" {
			return modulePlan{}, fmt.Errorf("no analyzable child modules found under %s: the go command ignores the testdata and underscore directories that hold its go.mod files", root)
		}
		return plan, nil
	}

	workspaces := map[string]workspaceFile{}
	for _, dir := range dirs {
		module := plannedModule{dir: dir}
		if path := enclosingFile(dir, "go.work", files); manageGoWork && path != "" {
			workspace, seen := workspaces[path]
			if !seen {
				workspace = readWorkspace(path, files)
				workspaces[path] = workspace
				if workspace.broken != "" {
					plan.diagnostics = append(plan.diagnostics, model.Diagnostic{Kind: "workspace", Message: fmt.Sprintf("%s cannot be loaded, so its modules were analysed with GOWORK=off: %s", path, workspace.broken)})
				}
			}
			if workspace.broken != "" || !workspace.usesDir(dir) {
				module.goWork = "off"
			}
		}
		plan.modules = append(plan.modules, module)
	}
	// When the module at root is the only one, root is loaded once, without the
	// merge.
	if len(plan.modules) == 1 && resolvedPath(plan.modules[0].dir) == resolvedPath(root) {
		plan.goWork, plan.modules = plan.modules[0].goWork, nil
	}
	return plan, nil
}

type workspaceFile struct {
	uses []string
	// broken says why the go command would refuse the workspace, if it would.
	broken string
}

func readWorkspace(path string, files *overlay.Files) workspaceFile {
	var workspace workspaceFile
	data, err := files.ReadFile(path)
	if err != nil {
		workspace.broken = err.Error()
		return workspace
	}
	parsed, err := modfile.ParseWork(path, data, nil)
	if err != nil {
		workspace.broken = err.Error()
		return workspace
	}
	modulePaths := map[string]string{}
	for _, use := range parsed.Use {
		dir := filepath.FromSlash(use.Path)
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(filepath.Dir(path), dir)
		}
		dir = filepath.Clean(dir)
		workspace.uses = append(workspace.uses, dir)
		goMod := filepath.Join(dir, "go.mod")
		if !fileExists(goMod, files) {
			workspace.broken = fmt.Sprintf("it uses %s, which has no go.mod", use.Path)
			continue
		}
		content, err := files.ReadFile(goMod)
		if err != nil {
			workspace.broken = err.Error()
			continue
		}
		modulePath := modfile.ModulePath(content)
		if other, ok := modulePaths[modulePath]; ok && other != dir && modulePath != "" {
			workspace.broken = fmt.Sprintf("module %s appears in both %s and %s", modulePath, other, dir)
		}
		modulePaths[modulePath] = dir
	}
	return workspace
}

func (w workspaceFile) usesDir(dir string) bool {
	resolved := resolvedPath(dir)
	for _, used := range w.uses {
		if resolvedPath(used) == resolved {
			return true
		}
	}
	return false
}

type moduleScan struct {
	// dirs are the directories with a go.mod, root included.
	dirs []string
	// ignored are those under testdata or underscore directories, which the go
	// command does not match.
	ignored     []string
	diagnostics []model.Diagnostic
}

// scanGoModules lists the module directories at and below root. Symlinked
// directories are not followed, so the walk cannot loop or leave the tree.
func scanGoModules(root string, files *overlay.Files) (moduleScan, error) {
	var scan moduleScan
	// WalkDir does not enter a root that is itself a symlink.
	walkRoot := resolvedPath(root)
	ignoredPrefixes := []string{}
	err := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == walkRoot {
				return walkErr
			}
			scan.diagnostics = append(scan.diagnostics, model.Diagnostic{Kind: "recurse", Message: fmt.Sprintf("module discovery skipped an unreadable path: %v", walkErr)})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path == walkRoot {
				return nil
			}
			switch name := d.Name(); {
			case name == "vendor", name == "node_modules", strings.HasPrefix(name, "."):
				return filepath.SkipDir
			case name == "testdata", strings.HasPrefix(name, "_"):
				ignoredPrefixes = append(ignoredPrefixes, path)
			}
			return nil
		}
		if d.Name() != "go.mod" {
			return nil
		}
		rel, err := filepath.Rel(walkRoot, filepath.Dir(path))
		if err != nil {
			return err
		}
		dir := filepath.Join(root, rel)
		if !fileExists(filepath.Join(dir, "go.mod"), files) {
			return nil
		}
		for _, prefix := range ignoredPrefixes {
			if isWithin(prefix, path) {
				scan.ignored = append(scan.ignored, dir)
				return nil
			}
		}
		scan.dirs = append(scan.dirs, dir)
		return nil
	})
	if err != nil {
		return moduleScan{}, err
	}
	scan.addOverlaid(root, files)
	scan.dirs = uniqueDirs(scan.dirs)
	return scan, nil
}

// addOverlaid adds the modules whose go.mod only the overlay supplies, by the
// rules of the walk, which does not see them.
func (scan *moduleScan) addOverlaid(root string, files *overlay.Files) {
	for path := range files.Contents() {
		dir := filepath.Dir(path)
		rel, err := filepath.Rel(root, dir)
		if filepath.Base(path) != "go.mod" || err != nil || !isWithin(root, dir) {
			continue
		}
		skipped, ignored := false, false
		for _, name := range strings.Split(filepath.ToSlash(rel), "/") {
			switch {
			case rel == ".":
			case name == "vendor", name == "node_modules", strings.HasPrefix(name, "."):
				skipped = true
			case name == "testdata", strings.HasPrefix(name, "_"):
				ignored = true
			}
		}
		switch {
		case skipped:
		case ignored:
			scan.ignored = append(scan.ignored, dir)
		default:
			scan.dirs = append(scan.dirs, dir)
		}
	}
	scan.ignored = uniqueDirs(scan.ignored)
}

// uniqueDirs orders directories and drops those that name one place twice.
func uniqueDirs(dirs []string) []string {
	sort.Strings(dirs)
	seen := map[string]bool{}
	var out []string
	for _, dir := range dirs {
		if resolved := resolvedPath(dir); !seen[resolved] {
			seen[resolved] = true
			out = append(out, dir)
		}
	}
	return out
}

// fileExists reports whether path is a regular file, following symlinks. A
// directory or a FIFO of that name is not a go.mod or go.work.
func fileExists(path string, files *overlay.Files) bool {
	if files.Replaced(path) || files.Removed(path) {
		return files.Replaced(path)
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// enclosingFile returns the nearest file of the given name in dir or above it,
// which is how the go command finds go.mod and go.work.
func enclosingFile(dir, name string, files *overlay.Files) string {
	for {
		if path := filepath.Join(dir, name); fileExists(path, files) {
			return path
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func resolvedPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}

// isWithin reports whether path is dir or lies below it.
func isWithin(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
