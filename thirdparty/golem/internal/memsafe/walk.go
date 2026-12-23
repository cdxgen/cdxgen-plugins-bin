package memsafe

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// The fact passes. Everything here is intraprocedural: one function body at a
// time, walked in source order, with branch states merged conservatively.
// Facts record what is known (a conversion, an extent, a guard, an allocation
// state, a finalizer release) and the rules read facts, never source text.
// Where the type information is missing, value tracking degrades gracefully
// and the passes record fewer facts rather than guessing.

type valueKind int

const (
	kindNone valueKind = iota
	kindUnsafePointer
	kindUintptr          // made from an unsafe.Pointer, a roundtrip candidate
	kindC                // memory a cgo helper allocated
	kindMapping          // memory syscall.Mmap and relatives returned
	kindStringAlias      // string aliasing a byte slice's storage
	kindReflectRaw       // raw address from reflect.Value.UnsafePointer, UnsafeAddr or reflect.NewAt
	kindGoPointerCarrier // a value whose memory holds Go pointers
)

// valueFact is what the passes know about one variable.
type valueFact struct {
	kind        valueKind
	api         string // the API that produced the value, for notes and messages
	allocID     int    // allocation record of C or mapped memory, 0 when none
	bounded     bool   // the value is a length or offset an extent bounds
	hasConst    bool   // the value is a constant
	constVal    int64
	escaped     bool // a uintptr was stored, passed or returned
	escapedPos  token.Pos
	fromPointer bool // a uintptr made from an unsafe.Pointer
	aliasBase   any  // the byte slice a string alias points into
}

// Allocation states of one piece of C or mapped memory.
const (
	stateAllocated = iota
	stateFreed
	stateMaybeFreed
)

type allocRecord struct {
	api         string
	family      string // "c" or "mapping"
	allocPos    token.Pos
	state       int
	deferFreed  bool
	escaped     bool
	reported    bool
	lastFreePos token.Pos
	freeAPI     string
}

type finalizerRecord struct {
	objKey any
	fields []string
	setPos token.Pos
}

type fieldUseRecord struct {
	objKey  any
	field   string
	pos     token.Pos
	through string // how the field was used: uintptr, unsafepointer, cgo, syscall or plain
}

type aliasRecord struct {
	aliasKey any
	baseKey  any
	created  token.Pos
}

// Use contexts, so a field use knows whether it happened through uintptr
// arithmetic, an unsafe.Pointer conversion, a call into C or syscall, or
// somewhere else.
const (
	ctxPlain          = "plain"
	ctxUintptr        = "uintptr"
	ctxUnsafePointer  = "unsafepointer"
	ctxCgo            = "cgo"
	ctxSyscall        = "syscall"
	ctxPointerArith   = "pointer-arithmetic"
	ctxKeepaliveField = "keepalive-field"
)

type funcWalker struct {
	inv        *inventory
	pkgPath    string
	filePath   string
	scope      string
	fnName     string
	fset       *token.FileSet
	info       *types.Info
	imports    map[string]string
	facts      map[any]*valueFact
	allocs     map[int]*allocRecord
	bounded    map[any]bool
	finalizers []*finalizerRecord
	fieldUses  []fieldUseRecord
	aliases    []aliasRecord
	lastUse    map[any]token.Pos
	keepAlive  map[any]token.Pos
	stmts      []ast.Stmt
	allocIDs   int
	findings   []model.MemorySafetyFinding
}

// functionStatements lists every statement of a body in source order,
// including the statements of nested blocks, so a rule can ask what comes
// after a position.
func functionStatements(body *ast.BlockStmt) []ast.Stmt {
	var out []ast.Stmt
	ast.Inspect(body, func(node ast.Node) bool {
		if stmt, ok := node.(ast.Stmt); ok && node != ast.Node(body) {
			out = append(out, stmt)
		}
		return true
	})
	return out
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

// report emits one finding at pos with the cwe the shape means. The
// confidence is the registry default, or the registry's per-CWE override,
// dropped one level in test-only code.
func (w *funcWalker) report(ruleID string, cwe int, api string, pos token.Pos, flow []model.MemorySafetyFlowStep) {
	rule := w.inv.registry.Rule(ruleID)
	if rule == nil || !ruleReportsCWE(rule, cwe) {
		return
	}
	confidence := w.inv.registry.ConfidenceFor(rule, cwe)
	if w.scope == "test" {
		confidence = lowerConfidence(confidence)
	}
	position := w.fset.Position(pos)
	finding, err := w.inv.registry.BuildFinding(ruleID, cwe, confidence, api, w.fnName, w.inv.relPath(w.filePath), position.Line, position.Column, flow, "")
	if err != nil {
		return
	}
	finding.UsageScopes = []string{w.scope}
	w.findings = append(w.findings, *finding)
}

func lowerConfidence(confidence string) string {
	switch confidence {
	case "high":
		return "medium"
	default:
		return "low"
	}
}

func (w *funcWalker) step(pos token.Pos, role string, note string) model.MemorySafetyFlowStep {
	position := w.fset.Position(pos)
	return model.MemorySafetyFlowStep{
		File:   w.inv.relPath(w.filePath),
		Line:   position.Line,
		Column: position.Column,
		Role:   role,
		Note:   note,
	}
}

// ---------------------------------------------------------------------------
// Function walk
// ---------------------------------------------------------------------------

func (w *funcWalker) walkFunction(fn *ast.FuncDecl) {
	// An exported function that returns a Go pointer hands C a pointer into
	// Go memory, which the cgo rules forbid.
	w.checkExportedCgoReturn(fn)
	w.walkStmts(fn.Body.List)
	w.checkLeaks()
	w.checkFinalizerUses()
}

// checkExportedCgoReturn reports CGO-003 for a //export function whose result
// is Go memory containing Go pointers.
func (w *funcWalker) checkExportedCgoReturn(fn *ast.FuncDecl) {
	if fn.Doc == nil || fn.Type.Results == nil {
		return
	}
	exported := false
	for _, comment := range fn.Doc.List {
		if strings.HasPrefix(strings.TrimSpace(comment.Text), "//export ") {
			exported = true
		}
	}
	if !exported {
		return
	}
	for _, field := range fn.Type.Results.List {
		if goMemoryContainsPointers(w.typeOfTypeExpr(field.Type)) {
			w.report("GOLEM-MS-CGO-003", 119, "unsafe.Pointer", fn.Pos(), []model.MemorySafetyFlowStep{
				w.step(fn.Pos(), "go-pointer", "unsafe.Pointer"),
			})
			return
		}
	}
}

// typeOfTypeExpr is the type a TYPE EXPRESSION denotes, for signature checks.
func (w *funcWalker) typeOfTypeExpr(expr ast.Expr) types.Type {
	if w.info != nil {
		if t := w.info.TypeOf(expr); t != nil && t != types.Typ[types.Invalid] {
			return t
		}
	}
	switch t := expr.(type) {
	case *ast.Ident:
		if obj := types.Universe.Lookup(t.Name); obj != nil {
			if tn, ok := obj.(*types.TypeName); ok {
				return tn.Type()
			}
		}
	case *ast.StarExpr:
		if inner := w.typeOfTypeExpr(t.X); inner != nil {
			return types.NewPointer(inner)
		}
	case *ast.SelectorExpr:
		if pkgPath := w.pkgPathOf(t.X); pkgPath == "C" {
			return namedFakeCType(t.Sel.Name)
		}
	}
	return nil
}

// valueType is the type of a VALUE expression, when the file carries type
// information. Nil means unknown.
func (w *funcWalker) valueType(expr ast.Expr) types.Type {
	if w.info == nil {
		return nil
	}
	t := w.info.TypeOf(expr)
	if t == nil || t == types.Typ[types.Invalid] {
		return nil
	}
	return t
}

// goMemoryContainsPointers reports whether memory reachable from a value of
// this type holds Go pointers: a pointer word, a string, slice, map, channel,
// function or interface header, or a struct or array holding one. Types of
// the fake C package are C memory and never count.
func goMemoryContainsPointers(t types.Type) bool {
	return memoryHoldsGoPointers(t, map[types.Type]bool{})
}

func memoryHoldsGoPointers(t types.Type, seen map[types.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	if isFakeCType(t) {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		// A pointer INTO C memory is a C pointer, not a Go one; anything
		// else the pointer value itself is a Go pointer.
		return !isFakeCType(u.Elem())
	case *types.Slice, *types.Map, *types.Chan, *types.Signature, *types.Interface:
		return true
	case *types.Basic:
		// A string's memory is a header with a data pointer inside.
		return u.Kind() == types.String
	case *types.Struct:
		structType := t.Underlying().(*types.Struct)
		for i := 0; i < structType.NumFields(); i++ {
			if memoryHoldsGoPointers(structType.Field(i).Type(), seen) {
				return true
			}
		}
		return false
	case *types.Array:
		return memoryHoldsGoPointers(t.Underlying().(*types.Array).Elem(), seen)
	}
	return false
}

// isFakeCType reports whether the type belongs to the fake C package, which
// is how the checks tell C memory from Go memory.
func isFakeCType(t types.Type) bool {
	named, ok := t.(*types.Named)
	return ok && named.Obj() != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "C"
}

// pointerRiskOfValue answers the CGO-003 question for one argument: does the
// memory C receives from this expression hold Go pointers? A direct string or
// scalar is copied, so it never does; a pointer or slice hands C a view into
// Go memory whose element type decides. An unsafe.Pointer conversion hides
// the view, so it is unwrapped first.
func (w *funcWalker) pointerRiskOfValue(expr ast.Expr) bool {
	if call, ok := unparen(expr).(*ast.CallExpr); ok && w.isUnsafePointerConversion(call) {
		return w.pointerRiskOfValue(call.Args[0])
	}
	t := w.valueType(expr)
	if t == nil {
		// Without type information, a value known to carry Go pointers and a
		// plain address-of a variable stay suspicious; scalars do not.
		if fact := w.factOfExpr(expr); fact != nil && fact.kind == kindGoPointerCarrier {
			return true
		}
		if star, ok := unparen(expr).(*ast.StarExpr); ok {
			return w.pointerRiskOfValue(star.X)
		}
		return false
	}
	return goMemoryContainsPointers(pointeeOfType(t))
}

// pointeeOfType returns the type of the memory a pointer, slice or direct
// value exposes: the element of a pointer or slice, the value itself for
// everything else.
func pointeeOfType(t types.Type) types.Type {
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return u.Elem()
	case *types.Slice:
		return u.Elem()
	}
	return t
}

func (w *funcWalker) walkStmts(stmts []ast.Stmt) {
	for _, stmt := range stmts {
		w.walkStmt(stmt)
	}
}

func (w *funcWalker) walkStmt(stmt ast.Stmt) {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		w.walkAssign(s)
	case *ast.ExprStmt:
		w.walkExpr(s.X, ctxPlain)
	case *ast.ReturnStmt:
		w.walkReturn(s)
	case *ast.IfStmt:
		w.walkIf(s)
	case *ast.DeferStmt:
		w.walkDefer(s)
	case *ast.BlockStmt:
		w.walkStmts(s.List)
	case *ast.ForStmt:
		if s.Init != nil {
			w.walkStmt(s.Init)
		}
		if s.Post != nil {
			w.walkStmt(s.Post)
		}
		w.walkStmt(s.Body)
	case *ast.RangeStmt:
		w.walkStmt(s.Body)
	case *ast.LabeledStmt:
		w.walkStmt(s.Stmt)
	case *ast.SwitchStmt:
		if s.Init != nil {
			w.walkStmt(s.Init)
		}
		if s.Tag != nil {
			w.walkExpr(s.Tag, ctxPlain)
		}
		for _, clause := range s.Body.List {
			if cc, ok := clause.(*ast.CaseClause); ok {
				for _, expr := range cc.List {
					w.walkExpr(expr, ctxPlain)
				}
				w.walkStmts(cc.Body)
			}
		}
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			w.walkStmt(s.Init)
		}
		if s.Assign != nil {
			w.walkStmt(s.Assign)
		}
		for _, clause := range s.Body.List {
			if cc, ok := clause.(*ast.CaseClause); ok {
				w.walkStmts(cc.Body)
			}
		}
	case *ast.SelectStmt:
		for _, clause := range s.Body.List {
			if cc, ok := clause.(*ast.CommClause); ok {
				if cc.Comm != nil {
					w.walkStmt(cc.Comm)
				}
				w.walkStmts(cc.Body)
			}
		}
	case *ast.GoStmt:
		w.walkExpr(s.Call, ctxPlain)
	case *ast.SendStmt:
		w.walkExpr(s.Chan, ctxPlain)
		w.walkExpr(s.Value, ctxPlain)
	case *ast.IncDecStmt:
		w.walkExpr(s.X, ctxPlain)
	case *ast.DeclStmt:
		w.walkDecl(s.Decl)
	}
}

// walkDecl handles a var declaration inside a function body.
func (w *funcWalker) walkDecl(decl ast.Decl) {
	specs, ok := decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range specs.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		// A var of a reflect header type is a header built by hand, whatever
		// fills it later.
		if !hasElidedLiteral(vs.Values) {
			w.checkHeaderType(vs.Type, vs.Pos())
		}
		for i, name := range vs.Names {
			if i < len(vs.Values) {
				w.bindResult(name, w.walkExpr(vs.Values[i], ctxPlain))
			}
		}
	}
}

// checkHeaderType reports HDR-001 when a type expression names a reflect
// header built as a value rather than reached through a real slice or string.
func (w *funcWalker) checkHeaderType(typeExpr ast.Expr, pos token.Pos) {
	if typeExpr == nil {
		return
	}
	if star, ok := unparen(typeExpr).(*ast.StarExpr); ok {
		w.checkHeaderType(star.X, pos)
		return
	}
	sel, ok := unparen(typeExpr).(*ast.SelectorExpr)
	if !ok || !w.isPkg(sel.X, "reflect") {
		return
	}
	if sel.Sel.Name == "SliceHeader" || sel.Sel.Name == "StringHeader" {
		w.report("GOLEM-MS-HDR-001", 119, "reflect."+sel.Sel.Name, pos, []model.MemorySafetyFlowStep{
			w.step(pos, "header", "reflect."+sel.Sel.Name),
		})
	}
}

// hasElidedLiteral reports whether a value is a composite literal that takes
// its type from the context, which is then checked at the literal.
func hasElidedLiteral(values []ast.Expr) bool {
	for _, value := range values {
		if lit, ok := unparen(value).(*ast.CompositeLit); ok && lit.Type == nil {
			return true
		}
	}
	return false
}

// checkElidedHeaderType is checkHeaderType for a literal written without a
// type, which only the type checker knows.
func (w *funcWalker) checkElidedHeaderType(lit *ast.CompositeLit, pos token.Pos) {
	if w.info == nil {
		return
	}
	typ := w.info.TypeOf(lit)
	if typ == nil {
		return
	}
	if pointer, ok := types.Unalias(typ).(*types.Pointer); ok {
		typ = pointer.Elem()
	}
	named, ok := types.Unalias(typ).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "reflect" {
		return
	}
	if name := named.Obj().Name(); name == "SliceHeader" || name == "StringHeader" {
		w.report("GOLEM-MS-HDR-001", 119, "reflect."+name, pos, []model.MemorySafetyFlowStep{
			w.step(pos, "header", "reflect."+name),
		})
	}
}

func (w *funcWalker) walkAssign(s *ast.AssignStmt) {
	// A write into a byte slice that a string alias points into breaks the
	// alias, which is the STR-001 shape.
	if s.Tok == token.ASSIGN {
		for _, lhs := range s.Lhs {
			w.checkAliasWrite(lhs, s)
			w.checkMappingUse(lhs, lhs.Pos())
		}
	}
	if len(s.Rhs) == 1 && len(s.Lhs) > 1 {
		facts := w.walkMultiValue(s.Rhs[0], ctxPlain)
		for i, lhs := range s.Lhs {
			var fact *valueFact
			if i < len(facts) {
				fact = facts[i]
			}
			w.bindResult(lhs, fact)
		}
	} else {
		for i, rhs := range s.Rhs {
			fact := w.walkExpr(rhs, ctxPlain)
			var lhs ast.Expr
			if i < len(s.Lhs) {
				lhs = s.Lhs[i]
			}
			w.bindResult(lhs, fact)
			// A store into a field, global or element escapes: a uintptr
			// held in memory outlives the expression, and a retained
			// allocation is not a leak this function reports.
			if lhs != nil {
				if _, isIdent := lhs.(*ast.Ident); !isIdent {
					w.markEscape(rhs, fact, rhs.Pos())
				}
			}
		}
	}
}

// bindResult attaches a produced fact to the variable that received it, and
// records the alias bookkeeping the string rule needs.
func (w *funcWalker) bindResult(lhs ast.Expr, fact *valueFact) {
	ident, ok := lhs.(*ast.Ident)
	if !ok || ident.Name == "_" {
		return
	}
	if fact == nil {
		delete(w.facts, w.keyOf(ident))
		return
	}
	w.setFact(ident, fact)
	if fact.kind == kindStringAlias {
		w.aliases = append(w.aliases, aliasRecord{aliasKey: w.keyOf(ident), baseKey: fact.aliasBase, created: ident.Pos()})
	}
}

func (w *funcWalker) walkReturn(s *ast.ReturnStmt) {
	for _, result := range s.Results {
		fact := w.walkExpr(result, ctxPlain)
		if fact == nil {
			if ident, ok := unparen(result).(*ast.Ident); ok {
				fact = w.factOf(ident)
			}
		}
		if fact == nil {
			continue
		}
		// A returned allocation escapes: the caller owns it now.
		if fact.allocID != 0 {
			if rec, ok := w.allocs[fact.allocID]; ok {
				rec.escaped = true
			}
		}
		if fact.kind == kindUintptr && fact.fromPointer {
			fact.escaped = true
			fact.escapedPos = result.Pos()
		}
	}
	// This exit loses every allocation still live on it.
	w.checkLeaks()
}

func (w *funcWalker) walkDefer(s *ast.DeferStmt) {
	call := s.Call
	if call == nil {
		return
	}
	// A deferred release counts on every exit: defer C.free(...),
	// defer syscall.Munmap(...).
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		name := sel.Sel.Name
		if (w.isPkg(sel.X, "C") && name == "free") || (w.isMmapPkg(sel.X) && name == "Munmap") {
			if len(call.Args) == 1 {
				if key, ok := w.pointerTargetKey(call.Args[0]); ok {
					if f := w.factOfKey(key); f != nil && f.allocID != 0 {
						if rec, ok := w.allocs[f.allocID]; ok {
							rec.deferFreed = true
						}
					}
				}
			}
			return
		}
	}
	// Other deferred calls are walked so facts inside them still register.
	if fnLit, ok := call.Fun.(*ast.FuncLit); ok {
		w.walkStmts(fnLit.Body.List)
		return
	}
	for _, arg := range call.Args {
		w.walkExpr(arg, ctxPlain)
	}
}

func (w *funcWalker) walkIf(s *ast.IfStmt) {
	if s.Init != nil {
		w.walkStmt(s.Init)
	}
	boundedInside, boundedAfter := w.guardBounds(s.Cond)
	thenReturns := blockEndsInReturn(s.Body)

	preFacts, preAllocs := w.cloneState()
	for key := range boundedInside {
		w.bounded[key] = true
	}
	w.walkStmt(s.Body)
	for key := range boundedInside {
		delete(w.bounded, key)
	}
	thenFacts, thenAllocs := w.facts, w.allocs

	elseFacts, elseAllocs := preFacts, preAllocs
	if s.Else != nil {
		w.facts, w.allocs = cloneState(preFacts, preAllocs)
		w.walkStmt(s.Else)
		elseFacts, elseAllocs = w.facts, w.allocs
	}

	switch {
	case thenReturns && s.Else == nil:
		w.facts, w.allocs = elseFacts, elseAllocs
	case thenReturns:
		w.facts, w.allocs = elseFacts, elseAllocs
	case s.Else != nil && blockEndsInReturn(elseAsBlock(s.Else)):
		w.facts, w.allocs = thenFacts, thenAllocs
	default:
		w.facts, w.allocs = mergeState(thenFacts, thenAllocs, elseFacts, elseAllocs)
	}
	for key := range boundedAfter {
		w.bounded[key] = true
	}
}

// guardBounds reads a guard `if n < len(buf)` or the early-exit form
// `if n > len(buf) { return }` and returns the variables it bounds inside the
// branch and after it.
func (w *funcWalker) guardBounds(cond ast.Expr) (map[any]bool, map[any]bool) {
	inside, after := map[any]bool{}, map[any]bool{}
	binary, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return inside, after
	}
	switch binary.Op {
	case token.LSS, token.LEQ, token.GTR, token.GEQ:
	default:
		return inside, after
	}
	leftIdent, leftIsIdent := unparen(binary.X).(*ast.Ident)
	rightIdent, rightIsIdent := unparen(binary.Y).(*ast.Ident)
	var key any
	boundsAfter := false
	switch {
	case leftIsIdent && w.extentGuardOperand(binary.Y):
		key = w.keyOf(leftIdent)
		// ident < extent holds inside; ident > extent holds after an exit.
		switch binary.Op {
		case token.LSS, token.LEQ:
			boundsAfter = false
		case token.GTR, token.GEQ:
			boundsAfter = true
		}
	case rightIsIdent && w.extentGuardOperand(binary.X):
		key = w.keyOf(rightIdent)
		// extent > ident is ident < extent, and the other way round.
		switch binary.Op {
		case token.GTR, token.GEQ:
			boundsAfter = false
		case token.LSS, token.LEQ:
			boundsAfter = true
		}
	default:
		return inside, after
	}
	if key == nil {
		return inside, after
	}
	if boundsAfter {
		after[key] = true
	} else {
		inside[key] = true
	}
	return inside, after
}

// extentOperand reports whether expr names an extent: a constant, a len or
// cap call, an unsafe.Sizeof, or a variable with a known bound.
func (w *funcWalker) extentOperand(expr ast.Expr) bool {
	switch e := unparen(expr).(type) {
	case *ast.BasicLit:
		if e.Kind == token.INT {
			_, err := strconv.ParseInt(e.Value, 0, 64)
			return err == nil
		}
		return false
	case *ast.CallExpr:
		if ident, ok := e.Fun.(*ast.Ident); ok && (ident.Name == "len" || ident.Name == "cap") && len(e.Args) == 1 {
			return true
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && w.isPkg(sel.X, "unsafe") && sel.Sel.Name == "Sizeof" {
			return true
		}
		return false
	case *ast.Ident:
		if fact := w.factOf(e); fact != nil && (fact.hasConst || fact.bounded) {
			return true
		}
		return w.bounded[w.keyOf(e)]
	}
	return false
}

// extentGuardOperand is extentOperand without the constants: a guard that
// bounds an offset by a number does not bound it by the object's extent, so
// `if n > 3 { return }` cannot silence the offset rule.
func (w *funcWalker) extentGuardOperand(expr ast.Expr) bool {
	switch e := unparen(expr).(type) {
	case *ast.CallExpr:
		if ident, ok := e.Fun.(*ast.Ident); ok && (ident.Name == "len" || ident.Name == "cap") && len(e.Args) == 1 {
			return true
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && w.isPkg(sel.X, "unsafe") && sel.Sel.Name == "Sizeof" {
			return true
		}
		return false
	case *ast.Ident:
		fact := w.factOf(e)
		return fact != nil && fact.bounded
	}
	return false
}

func elseAsBlock(stmt ast.Stmt) *ast.BlockStmt {
	if block, ok := stmt.(*ast.BlockStmt); ok {
		return block
	}
	if ifStmt, ok := stmt.(*ast.IfStmt); ok {
		return ifStmt.Body
	}
	return nil
}

func blockEndsInReturn(block *ast.BlockStmt) bool {
	if block == nil || len(block.List) == 0 {
		return false
	}
	_, ok := block.List[len(block.List)-1].(*ast.ReturnStmt)
	return ok
}

func (w *funcWalker) cloneState() (map[any]*valueFact, map[int]*allocRecord) {
	return cloneState(w.facts, w.allocs)
}

func cloneState(facts map[any]*valueFact, allocs map[int]*allocRecord) (map[any]*valueFact, map[int]*allocRecord) {
	outFacts := make(map[any]*valueFact, len(facts))
	for key, fact := range facts {
		copyFact := *fact
		outFacts[key] = &copyFact
	}
	outAllocs := make(map[int]*allocRecord, len(allocs))
	for id, rec := range allocs {
		copyRec := *rec
		outAllocs[id] = &copyRec
	}
	return outFacts, outAllocs
}

// mergeState joins the states of two branches. An allocation freed on one
// path only is maybe freed, and a fact seen on either path holds afterwards.
func mergeState(thenFacts map[any]*valueFact, thenAllocs map[int]*allocRecord, elseFacts map[any]*valueFact, elseAllocs map[int]*allocRecord) (map[any]*valueFact, map[int]*allocRecord) {
	facts := make(map[any]*valueFact, len(elseFacts))
	for key, fact := range elseFacts {
		copyFact := *fact
		facts[key] = &copyFact
	}
	for key, fact := range thenFacts {
		if _, ok := facts[key]; !ok {
			copyFact := *fact
			facts[key] = &copyFact
		}
	}
	allocs := make(map[int]*allocRecord, len(elseAllocs))
	for id, rec := range elseAllocs {
		copyRec := *rec
		allocs[id] = &copyRec
	}
	for id, thenRec := range thenAllocs {
		rec, ok := allocs[id]
		if !ok {
			copyRec := *thenRec
			allocs[id] = &copyRec
			continue
		}
		switch {
		case rec.state == stateFreed && thenRec.state == stateFreed:
			rec.state = stateFreed
		case rec.state == stateFreed || thenRec.state == stateFreed || rec.state == stateMaybeFreed || thenRec.state == stateMaybeFreed:
			rec.state = stateMaybeFreed
		}
		rec.escaped = rec.escaped || thenRec.escaped
		rec.deferFreed = rec.deferFreed || thenRec.deferFreed
	}
	return facts, allocs
}
