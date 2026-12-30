package memsafe

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
)

// SourceFile is one file the memory-safety passes read. The analyzer builds
// the list: typed syntax comes from the packages the loader returned, and
// files that import "C" are parsed and type-checked separately so the passes
// see the hand-written source whatever CGO_ENABLED was. Info may hold partial
// type information; the passes degrade to value tracking without it.
type SourceFile struct {
	Path    string
	PkgPath string
	Fset    *token.FileSet
	File    *ast.File
	Info    *types.Info
}

// Run walks the files and returns the memory-safety findings of the shared
// contract, deduplicated and ordered by file, line, column and rule id. Paths
// in the findings are relative to moduleRoot with forward slashes.
func Run(files []SourceFile, moduleRoot string) ([]model.MemorySafetyFinding, error) {
	registry, err := BuiltinRegistry()
	if err != nil {
		return nil, err
	}
	inv := &inventory{
		registry:   registry,
		moduleRoot: moduleRoot,
	}
	seen := map[string]bool{}
	for _, sf := range files {
		if sf.File == nil || seen[sf.Path] {
			continue
		}
		seen[sf.Path] = true
		inv.walkFile(sf)
	}
	findings := dedupeFindings(inv.findings)
	sortFindings(findings)
	return findings, nil
}

type inventory struct {
	registry   *Registry
	moduleRoot string
	findings   []model.MemorySafetyFinding
}

// walkFile walks every function body of one file. The usage scope decides two
// things the plan states: findings carry the scope so consumers can prefer
// runtime code, and a finding in test-only code keeps its rule but drops one
// confidence level.
func (inv *inventory) walkFile(sf SourceFile) {
	scope := usageScope(sf.Path)
	for _, decl := range sf.File.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		w := &funcWalker{
			inv:       inv,
			pkgPath:   sf.PkgPath,
			filePath:  sf.Path,
			scope:     scope,
			fnName:    canonicalFuncName(sf.PkgPath, fn),
			fset:      sf.Fset,
			info:      sf.Info,
			imports:   importPaths(sf.File),
			facts:     map[any]*valueFact{},
			allocs:    map[int]*allocRecord{},
			bounded:   map[any]bool{},
			lastUse:   map[any]token.Pos{},
			keepAlive: map[any]token.Pos{},
			stmts:     functionStatements(fn.Body),
		}
		w.walkFunction(fn)
		inv.findings = append(inv.findings, w.findings...)
	}
}

func usageScope(path string) string {
	if strings.HasSuffix(filepath.Base(path), "_test.go") {
		return "test"
	}
	return "runtime"
}

// canonicalFuncName names the enclosing function of a finding: the package
// path, then the receiver type as written in the source, then the function
// name, as in `example.com/fx.(*Box[T]).Load` or `example.com/fx.Plain.Load`.
// Keeping the receiver's type parameters keeps a method of a generic type
// distinct from a package-level function of the same name and from the
// methods of other types. Parentheses around the receiver are dropped, so
// `func (p (Plain)) X()` and `func (p Plain) X()` name the method the same
// way. The type parameters keep the names the receiver gives them, which may
// differ from the type declaration's own. This is not the spelling of golem's
// call graph, which names instantiations with the package path inside the
// parentheses (`(*example.com/fx.Box[int]).Load`).
func canonicalFuncName(pkgPath string, fn *ast.FuncDecl) string {
	name := fn.Name.Name
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		receiver := types.ExprString(unparenReceiver(fn.Recv.List[0].Type))
		if receiver != "" {
			if strings.HasPrefix(receiver, "*") {
				name = "(" + receiver + ")." + name
			} else {
				name = receiver + "." + name
			}
		}
	}
	if pkgPath != "" {
		return pkgPath + "." + name
	}
	return name
}

// unparenReceiver removes the parentheses a receiver type may be written
// with, both around the whole type and around the operand of a pointer.
func unparenReceiver(expr ast.Expr) ast.Expr {
	expr = ast.Unparen(expr)
	if star, ok := expr.(*ast.StarExpr); ok {
		inner := ast.Unparen(star.X)
		if inner != star.X {
			return &ast.StarExpr{Star: star.Star, X: inner}
		}
	}
	return expr
}

// importPaths maps the file's local package names to import paths. It is the
// textual fallback for the package-name questions the type information
// answers when it is present.
func importPaths(file *ast.File) map[string]string {
	out := map[string]string{}
	for _, spec := range file.Imports {
		path := strings.Trim(spec.Path.Value, `"`)
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "" || name == "_" || name == "." {
			name = filepath.Base(path)
		}
		out[name] = path
	}
	return out
}

// TypeCheckCgoFile type-checks one parsed cgo file with `import "C"` faked, so
// the Go-side expressions carry real types without running cgo or a C
// compiler. The checker records what it can and tolerates what it cannot:
// calls into C functions the fake package does not declare produce errors the
// pass ignores, and the Go declarations around them keep their types.
func TypeCheckCgoFile(fset *token.FileSet, file *ast.File) *types.Info {
	conf := types.Config{
		FakeImportC: true,
		// The pass reads whatever information survives a file it does not
		// control; every error is tolerated and recorded nowhere.
		Error: func(error) {},
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			return nil, fmt.Errorf("no source available for %q", path)
		}),
	}
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Uses:       map[*ast.Ident]types.Object{},
		Defs:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	// types.Unsafe answers the one import every unsafe rule needs without
	// touching the file system. Other imports fail their lookup and leave
	// those identifiers untyped, which the passes treat as unknown.
	_, _ = conf.Check(file.Name.Name, fset, []*ast.File{file}, info)
	return info
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) {
	return f(path)
}

func dedupeFindings(in []model.MemorySafetyFinding) []model.MemorySafetyFinding {
	seen := map[string]bool{}
	out := make([]model.MemorySafetyFinding, 0, len(in))
	for _, finding := range in {
		key := finding.DedupKey()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, finding)
	}
	return out
}

func sortFindings(findings []model.MemorySafetyFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		left, right := findings[i], findings[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Column != right.Column {
			return left.Column < right.Column
		}
		if left.RuleID != right.RuleID {
			return left.RuleID < right.RuleID
		}
		return left.Fingerprint < right.Fingerprint
	})
}

// relPath renders a file path the way the finding contract asks: relative to
// the analysed root, with forward slashes.
func (inv *inventory) relPath(path string) string {
	clean := filepath.Clean(path)
	if inv.moduleRoot != "" {
		if rel, err := filepath.Rel(filepath.Clean(inv.moduleRoot), clean); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(clean)
}

// ReadCgoFile parses one file that imports "C" and hands back a SourceFile
// with the best type information available. Only a regular file is read, so a
// FIFO or device under a .go name cannot block the read.
func ReadCgoFile(path, pkgPath string, files *overlay.Files) (SourceFile, bool) {
	if !files.IsRegular(path) {
		return SourceFile{}, false
	}
	data, err := files.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `import "C"`) {
		return SourceFile{}, false
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, data, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return SourceFile{}, false
	}
	return SourceFile{
		Path:    path,
		PkgPath: pkgPath,
		Fset:    fset,
		File:    file,
		Info:    TypeCheckCgoFile(fset, file),
	}, true
}
