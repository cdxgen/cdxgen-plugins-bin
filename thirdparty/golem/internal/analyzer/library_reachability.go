package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/rta"
)

// libraryReachability computes the slice verdict of a module without a main
// function. Such a module is entered through what other modules can name, so
// the roots are its exported API, together with the initializers and
// registrations in base.
//
// The program that uses the library is not there to be analysed, so its part
// is modelled: it calls every exported function and method, every method of an
// interface value the API hands out, and every function value the API hands
// out. Without the last two, code reached only through an interface or a
// callback the library returns would read as unreachable.
//
// ok is false when no honest verdict exists: a part of the module was not
// loaded, so its API is not fully known, or the module has functions and none
// of them can be reached from outside (for example, code used only by tests).
// A module without any function has a verdict: nothing but initializers runs.
//
// A package that an application of the same run loaded is judged by what that
// application calls, and its exported API adds no roots; see
// applicationPackages.
func (a *Analyzer) libraryReachability(report *model.Report, ctx *ssaContext, base []*ssa.Function) (*libraryCaller, bool) {
	judged := a.options.applications.judged(a)
	if !a.moduleFullyLoaded(report, ctx, judged) {
		return nil, false
	}
	lib := &libraryCaller{
		analyzer:   a,
		prog:       ctx.program,
		roots:      map[*ssa.Function]bool{},
		generic:    map[*ssa.Function]bool{},
		scanned:    map[*ssa.Function]bool{},
		interfaces: map[string]*types.Interface{},
	}
	for _, fn := range callableFunctions(base) {
		lib.roots[fn] = true
	}
	hasFunctions := false
	for _, pkg := range ctx.packages {
		if !a.isLocalSSAPackage(pkg) || judged[pkg.Pkg.Path()] {
			continue
		}
		hasFunctions = hasFunctions || declaresFunctions(pkg)
		if a.isImportable(pkg.Pkg) {
			lib.addPackageAPI(pkg)
		}
	}
	lib.solve(ctx)
	if hasFunctions && !lib.hasAPI {
		return nil, false
	}
	// An instance runs the code of its generic function, and data-flow nodes
	// may name either.
	for _, fn := range ctx.functions {
		if origin := outermost(fn).Origin(); origin != nil && lib.generic[origin] {
			lib.reachable[fn.String()] = true
		}
	}
	return lib, true
}

// moduleFullyLoaded reports whether every package of the analysed module was
// built from its complete source. Files that import "C" are not loaded unless
// cgo is on, and a package with errors has no function bodies. The packages in
// judged do not need to be complete.
func (a *Analyzer) moduleFullyLoaded(report *model.Report, ctx *ssaContext, judged map[string]bool) bool {
	for _, pkg := range ctx.packages {
		if pkg == nil || pkg.Pkg == nil {
			return false
		}
		path := pkg.Pkg.Path()
		if loaded := a.packageByPath[path]; loaded != nil && len(loaded.Errors) > 0 && !judged[path] {
			return false
		}
	}
	if report.Cgo != nil && report.Cgo.Mode != "enabled" {
		for _, summary := range report.Cgo.Packages {
			vendored := strings.Contains(summary.PackagePath, "/vendor/")
			if summary.FileCount > 0 && !vendored && !judged[summary.PackagePath] && isLocalModule(a.moduleForPackagePath(summary.PackagePath)) {
				return false
			}
		}
	}
	return true
}

// applicationPackages records which packages the applications of a multi-module
// run loaded from their source directories. An application that imports a
// library of the same tree shows how the library is used, so its verdict holds
// for the packages it loads. An application below the directory of the library,
// such as its examples, does not: it uses the library but is not what the
// library is for.
type applicationPackages struct {
	// loadedBy maps a package directory to the directories of the
	// applications that loaded it.
	loadedBy map[string][]string
}

// record adds the packages loaded for the application a analysed.
func (p *applicationPackages) record(a *Analyzer) {
	if p == nil {
		return
	}
	app := resolvedPath(a.options.Dir)
	for path, pkg := range a.packageByPath {
		if len(pkg.GoFiles) == 0 || a.standardByPath[path] {
			continue
		}
		dir := resolvedPath(filepath.Dir(pkg.GoFiles[0]))
		p.loadedBy[dir] = append(p.loadedBy[dir], app)
	}
}

// judged returns the import paths of the packages of the library a analyses
// that an application judges.
func (p *applicationPackages) judged(a *Analyzer) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	library := resolvedPath(a.options.Dir)
	for path, pkg := range a.packageByPath {
		if len(pkg.GoFiles) == 0 || !isLocalModule(a.moduleForPackagePath(path)) {
			continue
		}
		for _, app := range p.loadedBy[resolvedPath(filepath.Dir(pkg.GoFiles[0]))] {
			if !isWithin(library, app) {
				out[path] = true
			}
		}
	}
	return out
}

// applicationsFirst orders the indexes of modules so that those with a main
// package come first, as the verdict of a library depends on the applications
// that load it.
func applicationsFirst(modules []plannedModule, files *overlay.Files) []int {
	var applications, libraries []int
	for i, module := range modules {
		if hasMainPackage(module.dir, files) {
			applications = append(applications, i)
		} else {
			libraries = append(libraries, i)
		}
	}
	return append(applications, libraries...)
}

// hasMainPackage reports whether the module at root has a file of package main.
func hasMainPackage(root string, files *overlay.Files) bool {
	named := root
	root = resolvedPath(root)
	found := false
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (name == "vendor" || name == "testdata" || name == "node_modules" ||
				strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || fileExists(filepath.Join(path, "go.mod"), nil)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		// The overlay names files below the directory as it was given.
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		data, err := files.ReadFile(filepath.Join(named, rel))
		if err != nil {
			return nil
		}
		file, _ := parser.ParseFile(token.NewFileSet(), path, data, parser.PackageClauseOnly)
		if file != nil && file.Name != nil && file.Name.Name == "main" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func (a *Analyzer) isLocalSSAPackage(pkg *ssa.Package) bool {
	return pkg != nil && pkg.Pkg != nil && isLocalModule(a.moduleForPackagePath(pkg.Pkg.Path()))
}

// isImportable reports whether code outside the module can use pkg. A package
// below an internal directory of the module is out of reach. When the module
// path itself contains internal, its packages serve sibling modules. A main
// package without a main function is a plugin, whose exported symbols the host
// program looks up.
func (a *Analyzer) isImportable(pkg *types.Package) bool {
	rel := pkg.Path()
	if mod := a.moduleForPackagePath(rel); mod != nil {
		rel = strings.TrimPrefix(rel, mod.Path)
	}
	for _, element := range strings.Split(rel, "/") {
		if element == "internal" {
			return false
		}
	}
	return true
}

// declaresFunctions reports whether pkg has a function, method or function
// literal of its own besides its initializers.
func declaresFunctions(pkg *ssa.Package) bool {
	for _, member := range pkg.Members {
		switch m := member.(type) {
		case *ssa.Function:
			if !isPackageInitializer(m) || len(m.AnonFuncs) > 0 {
				return true
			}
		case *ssa.Type:
			if named, ok := types.Unalias(m.Type()).(*types.Named); ok && named.Obj().Pkg() == pkg.Pkg && named.NumMethods() > 0 && !types.IsInterface(named) {
				return true
			}
		}
	}
	return false
}

// libraryCaller stands for the unknown program that uses a library.
type libraryCaller struct {
	analyzer *Analyzer
	prog     *ssa.Program
	hasAPI   bool

	// roots are the functions RTA starts from. generic holds the reached
	// functions that still have type parameters: RTA needs concrete types, so
	// their bodies are read here and what they call becomes a root.
	roots   map[*ssa.Function]bool
	generic map[*ssa.Function]bool

	// interfaces and signatures are what the caller can invoke on the values
	// it is handed.
	interfaces map[string]*types.Interface
	signatures typeutil.Map

	seenOut, seenIn typeutil.Map
	scanned         map[*ssa.Function]bool
	addressTaken    []*ssa.Function

	reachable map[string]bool
	packages  []string
	standard  []string
	algorithm string
}

// addPackageAPI adds the exported functions of pkg and what its exported
// types and variables give access to.
func (l *libraryCaller) addPackageAPI(pkg *ssa.Package) {
	for _, member := range pkg.Members {
		fn, isFunction := member.(*ssa.Function)
		obj := member.Object()
		if obj == nil {
			continue
		}
		if isFunction && (obj.Exported() || isCgoExport(fn)) {
			l.addAPI(fn)
			l.handIn(fn.Signature.Params())
			l.handOut(fn.Signature.Results())
			continue
		}
		if !obj.Exported() {
			continue
		}
		switch obj.(type) {
		case *types.TypeName, *types.Var:
			l.handOut(obj.Type())
		}
	}
}

// isCgoExport reports whether fn carries an //export directive, which makes it
// callable from C whatever its name is.
func isCgoExport(fn *ssa.Function) bool {
	decl, ok := fn.Syntax().(*ast.FuncDecl)
	if !ok || decl.Doc == nil {
		return false
	}
	for _, comment := range decl.Doc.List {
		if strings.HasPrefix(comment.Text, "//export ") {
			return true
		}
	}
	return false
}

func (l *libraryCaller) addAPI(fn *ssa.Function) {
	if fn != nil {
		l.hasAPI = true
		l.addRoot(fn)
	}
}

// addRoot adds a function that runs, and reports whether it is new.
func (l *libraryCaller) addRoot(fn *ssa.Function) bool {
	if fn == nil || l.roots[fn] || l.generic[fn] {
		return false
	}
	if !isParameterized(fn) {
		l.roots[fn] = true
		return true
	}
	// The body with the calls is that of the generic function; a partial
	// instance only forwards to it.
	if origin := fn.Origin(); origin != nil && origin != fn {
		return l.addRoot(origin)
	}
	l.generic[fn] = true
	l.readGenericBody(fn)
	return true
}

// readGenericBody follows the calls of a function RTA cannot visit. Every
// function it mentions is taken as called, and every type it converts to an
// interface as having all its exported methods called.
func (l *libraryCaller) readGenericBody(fn *ssa.Function) {
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			for _, operand := range instr.Operands(nil) {
				if target, ok := (*operand).(*ssa.Function); ok {
					l.addRoot(target)
				}
			}
			switch x := instr.(type) {
			case ssa.CallInstruction:
				common := x.Common()
				if common.IsInvoke() {
					l.addInterface(common.Value.Type())
				} else if common.StaticCallee() == nil {
					l.signatures.Set(common.Signature(), true)
				}
			case *ssa.MakeInterface:
				l.addMethods(x.X.Type(), nil)
			}
		}
	}
}

// addMethods adds the exported methods of T and *T as roots. each, when set,
// receives the signature of every method.
func (l *libraryCaller) addMethods(T types.Type, each func(*types.Signature)) {
	T = types.Unalias(T)
	if _, ok := T.(*types.TypeParam); ok || types.IsInterface(T) {
		return
	}
	if _, ok := T.(*types.Pointer); !ok {
		T = types.NewPointer(T)
	}
	for selection := range l.prog.MethodSets.MethodSet(T).Methods() {
		method := selection.Obj().(*types.Func)
		if !method.Exported() {
			continue
		}
		if each != nil {
			each(method.Signature())
		}
		fn := l.prog.MethodValue(selection)
		if fn == nil {
			// A generic method, or a method of a generic type.
			fn = l.prog.FuncValue(method.Origin())
		}
		if fn == nil {
			// Promoted from an interface embedded in a generic type.
			l.addInterface(method.Signature().Recv().Type())
			continue
		}
		l.addAPI(fn)
	}
}

func (l *libraryCaller) addInterface(T types.Type) {
	if iface, ok := T.Underlying().(*types.Interface); ok && iface.NumMethods() > 0 {
		l.interfaces[types.TypeString(iface, nil)] = iface
	}
}

// handOut records what the caller can do with a value of type T that the
// library gives it. The types of the module are followed to the values their
// methods and fields give in turn. Of a type from another module only the
// methods count, because following it further would take in the whole API of
// that module.
func (l *libraryCaller) handOut(T types.Type) {
	T = boundedType(T)
	if l.seenOut.At(T) != nil {
		return
	}
	l.seenOut.Set(T, true)
	switch t := T.(type) {
	case *types.Named:
		for arg := range t.TypeArgs().Types() {
			l.handOut(arg)
		}
		local := l.isLocal(t)
		if types.IsInterface(t) {
			l.addInterface(t)
			if local {
				l.handOut(t.Underlying())
			}
			return
		}
		var follow func(*types.Signature)
		if local {
			follow = func(sig *types.Signature) {
				l.handIn(sig.Params())
				l.handOut(sig.Results())
			}
		}
		l.addMethods(t, follow)
		if _, isFunc := t.Underlying().(*types.Signature); local || isFunc {
			l.handOut(t.Underlying())
		}
	case *types.Interface:
		l.addInterface(t)
		for method := range t.Methods() {
			if method.Exported() {
				l.handIn(method.Signature().Params())
				l.handOut(method.Signature().Results())
			}
		}
	case *types.Signature:
		l.signatures.Set(t, true)
		l.handIn(t.Params())
		l.handOut(t.Results())
	case *types.Struct:
		for field := range t.Fields() {
			if field.Exported() {
				l.handOut(field.Type())
				l.handIn(field.Type())
			}
		}
	default:
		eachElement(t, l.handOut)
	}
}

// handIn records what the library gives the caller through a value of type T
// that the caller supplies: the arguments of a callback, and the arguments of
// the methods of an interface the caller implements.
func (l *libraryCaller) handIn(T types.Type) {
	T = boundedType(T)
	if l.seenIn.At(T) != nil {
		return
	}
	l.seenIn.Set(T, true)
	switch t := T.(type) {
	case *types.Named:
		if _, isFunc := t.Underlying().(*types.Signature); isFunc || types.IsInterface(t) && l.isLocal(t) {
			l.handIn(t.Underlying())
		}
	case *types.Interface:
		for method := range t.Methods() {
			l.handOut(method.Signature().Params())
			l.handIn(method.Signature().Results())
		}
	case *types.Signature:
		l.handOut(t.Params())
		l.handIn(t.Results())
	case *types.Struct:
		for field := range t.Fields() {
			l.handIn(field.Type())
		}
	default:
		eachElement(t, l.handIn)
	}
}

// maxTypeNesting is how deep the type arguments of an instance are followed.
// The compiler rejects a method that returns an ever larger instance of its
// type, such as func (List[T]) Pairs() List[Pair[T]], but source with such an
// error can still be loaded, and following it would not end.
const maxTypeNesting = 2

// boundedType resolves aliases, and replaces an instance by its generic type
// where following it could go on forever: when its type arguments are nested
// deeper than maxTypeNesting, or have type parameters. The result Box[U] of a
// generic method Map[U] has a new U each time the method is looked up.
func boundedType(T types.Type) types.Type {
	T = types.Unalias(T)
	named, ok := T.(*types.Named)
	if ok && named.TypeArgs().Len() > 0 &&
		(hasTypeParameter(named, map[types.Type]bool{}) || typeNesting(named, maxTypeNesting+1) > maxTypeNesting) {
		return named.Origin()
	}
	return T
}

// typeNesting returns how many type constructors enclose the innermost element
// of T, counting no further than limit.
func typeNesting(T types.Type, limit int) int {
	deepest := 0
	if limit <= 0 {
		return deepest
	}
	visit := func(element types.Type) { deepest = max(deepest, 1+typeNesting(element, limit-1)) }
	switch t := types.Unalias(T).(type) {
	case *types.Named:
		for arg := range t.TypeArgs().Types() {
			visit(arg)
		}
	case *types.Signature:
		visit(t.Params())
		visit(t.Results())
	case *types.Struct:
		for field := range t.Fields() {
			visit(field.Type())
		}
	default:
		eachElement(t, visit)
	}
	return deepest
}

func (l *libraryCaller) isLocal(t *types.Named) bool {
	pkg := t.Obj().Pkg()
	return pkg != nil && isLocalModule(l.analyzer.moduleForPackagePath(pkg.Path()))
}

// eachElement calls f for the types a composite type is made of.
func eachElement(T types.Type, f func(types.Type)) {
	switch t := T.(type) {
	case *types.Pointer:
		f(t.Elem())
	case *types.Slice:
		f(t.Elem())
	case *types.Array:
		f(t.Elem())
	case *types.Chan:
		f(t.Elem())
	case *types.Map:
		f(t.Key())
		f(t.Elem())
	case *types.Tuple:
		for v := range t.Variables() {
			f(v.Type())
		}
	}
}

// solve alternates between RTA, which finds what the roots reach, and the
// caller, which can use the values that code produces, until neither adds
// anything.
func (l *libraryCaller) solve(ctx *ssaContext) {
	for {
		graph, concrete := l.buildGraph(ctx)
		functions := l.reached(graph)
		grown := false
		for _, fn := range functions {
			l.collectAddressTaken(fn)
		}
		for _, fn := range l.addressTaken {
			if l.signatures.At(fn.Signature) != nil && l.addRoot(fn) {
				l.hasAPI = true
				grown = true
			}
		}
		for _, iface := range l.interfaces {
			for _, T := range concrete {
				if !types.Implements(T, iface) {
					continue
				}
				for method := range iface.Methods() {
					if method.Exported() && l.addRoot(l.prog.LookupMethod(T, method.Pkg(), method.Name())) {
						l.hasAPI = true
						grown = true
					}
				}
			}
		}
		if grown {
			continue
		}
		l.reachable = make(map[string]bool, len(functions))
		for _, fn := range functions {
			l.reachable[fn.String()] = true
		}
		l.packages, l.standard = l.analyzer.packagesOf(functions)
		return
	}
}

// buildGraph returns the RTA graph of the current roots and the concrete types
// that can be inside an interface. CHA is the fallback, as in
// buildRawCallGraph.
func (l *libraryCaller) buildGraph(ctx *ssaContext) (*callgraph.Graph, []types.Type) {
	var concrete []types.Type
	addType := func(T types.Type) {
		if !types.IsInterface(T) {
			concrete = append(concrete, T)
		}
	}
	if l.algorithm != "cha" && len(l.roots) > 0 {
		graph, diagnostics := guardAlgorithm(sliceReachabilityMode, func() *callgraph.Graph {
			result := rta.Analyze(l.sortedRoots(), true)
			result.RuntimeTypes.Iterate(func(T types.Type, _ any) { addType(T) })
			return result.CallGraph
		})
		if !panicked(diagnostics) {
			l.algorithm = sliceReachabilityMode
			return graph, concrete
		}
	}
	if len(l.roots) == 0 {
		l.algorithm = sliceReachabilityMode
		return nil, nil
	}
	concrete = nil
	for _, T := range l.prog.RuntimeTypes() {
		addType(T)
	}
	graph, algorithm, _ := l.analyzer.buildRawCallGraph(ctx, "cha")
	l.algorithm = algorithm
	return graph, concrete
}

func (l *libraryCaller) sortedRoots() []*ssa.Function {
	roots := make([]*ssa.Function, 0, len(l.roots))
	for fn := range l.roots {
		roots = append(roots, fn)
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].String() < roots[j].String() })
	return roots
}

// reached lists the roots, the generic functions and everything the graph
// reaches from the roots. A root without calls has no node in an RTA graph.
func (l *libraryCaller) reached(graph *callgraph.Graph) []*ssa.Function {
	queue := l.sortedRoots()
	seen := make(map[*ssa.Function]bool, len(queue))
	for _, fn := range queue {
		seen[fn] = true
	}
	for i := 0; graph != nil && i < len(queue); i++ {
		node := graph.Nodes[queue[i]]
		if node == nil {
			continue
		}
		for _, edge := range node.Out {
			if callee := edge.Callee.Func; callee != nil && !seen[callee] {
				seen[callee] = true
				queue = append(queue, callee)
			}
		}
	}
	for fn := range l.generic {
		queue = append(queue, fn)
	}
	return queue
}

// collectAddressTaken records the functions fn uses as values.
func (l *libraryCaller) collectAddressTaken(fn *ssa.Function) {
	if l.scanned[fn] {
		return
	}
	l.scanned[fn] = true
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			operands := instr.Operands(nil)
			if call, ok := instr.(ssa.CallInstruction); ok && !call.Common().IsInvoke() {
				operands = operands[1:]
			}
			for _, operand := range operands {
				if target, ok := (*operand).(*ssa.Function); ok {
					l.addressTaken = append(l.addressTaken, target)
				}
			}
		}
	}
}

func outermost(fn *ssa.Function) *ssa.Function {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	return fn
}

// isParameterized reports whether the body of fn depends on type parameters
// that have no type argument.
func isParameterized(fn *ssa.Function) bool {
	top := outermost(fn)
	if len(top.TypeArgs()) == 0 {
		return top.TypeParams().Len() > 0
	}
	for _, arg := range top.TypeArgs() {
		if hasTypeParameter(arg, map[types.Type]bool{}) {
			return true
		}
	}
	return false
}

func hasTypeParameter(T types.Type, seen map[types.Type]bool) bool {
	T = types.Unalias(T)
	if seen[T] {
		return false
	}
	seen[T] = true
	found := false
	check := func(element types.Type) { found = found || hasTypeParameter(element, seen) }
	switch t := T.(type) {
	case *types.TypeParam:
		return true
	case *types.Named:
		for arg := range t.TypeArgs().Types() {
			check(arg)
		}
		// A type declared inside a generic function can use its parameters.
		if pkg := t.Obj().Pkg(); pkg != nil && t.Obj().Parent() != pkg.Scope() {
			check(t.Underlying())
		}
	case *types.Signature:
		check(t.Params())
		check(t.Results())
	case *types.Struct:
		for field := range t.Fields() {
			check(field.Type())
		}
	case *types.Interface:
		for method := range t.Methods() {
			check(method.Signature())
		}
	default:
		eachElement(t, check)
	}
	return found
}
