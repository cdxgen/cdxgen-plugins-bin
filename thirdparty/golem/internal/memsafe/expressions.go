package memsafe

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// The expression half of the walker: every expression evaluation returns the
// fact the expression produces, and the rules fire where the facts say so.

// walkExpr evaluates one expression under the given use context and records
// the facts and findings it implies.
func (w *funcWalker) walkExpr(expr ast.Expr, through string) *valueFact {
	if expr == nil {
		return nil
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return w.walkExpr(e.X, through)
	case *ast.Ident:
		return w.identFact(e)
	case *ast.CallExpr:
		return w.walkCall(e, through)
	case *ast.SelectorExpr:
		return w.selectorFact(e, through)
	case *ast.StarExpr:
		return w.walkExpr(e.X, through)
	case *ast.IndexExpr:
		w.checkMappingUse(e.X, expr.Pos())
		return w.walkExpr(e.X, through)
	case *ast.SliceExpr:
		w.checkMappingUse(e.X, expr.Pos())
		return w.walkExpr(e.X, through)
	case *ast.BinaryExpr:
		left := w.walkExpr(e.X, through)
		right := w.walkExpr(e.Y, through)
		return w.binaryFact(e, left, right)
	case *ast.UnaryExpr:
		return w.walkExpr(e.X, through)
	case *ast.CompositeLit:
		if e.Type != nil {
			w.checkHeaderType(e.Type, e.Pos())
		} else {
			w.checkElidedHeaderType(e, e.Pos())
		}
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				w.walkExpr(kv.Value, through)
			} else {
				w.walkExpr(elt, through)
			}
		}
		return nil
	case *ast.FuncLit:
		w.walkStmts(e.Body.List)
		return nil
	case *ast.TypeAssertExpr:
		return w.walkExpr(e.X, through)
	case *ast.KeyValueExpr:
		return w.walkExpr(e.Value, through)
	case *ast.BasicLit:
		fact := &valueFact{}
		if e.Kind == token.INT {
			if value, err := strconv.ParseInt(e.Value, 0, 64); err == nil {
				fact.hasConst = true
				fact.constVal = value
			}
		}
		return fact
	case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.StructType, *ast.InterfaceType, *ast.Ellipsis:
		return nil
	}
	return nil
}

// walkMultiValue evaluates a call that returns several results, so the first
// result carries the fact the rule needs.
func (w *funcWalker) walkMultiValue(expr ast.Expr, through string) []*valueFact {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		w.walkExpr(expr, through)
		return nil
	}
	fact := w.walkCall(call, through)
	if fact == nil {
		return nil
	}
	return []*valueFact{fact}
}

func (w *funcWalker) identFact(ident *ast.Ident) *valueFact {
	w.noteUse(ident)
	fact := w.factOf(ident)
	if fact != nil {
		copyFact := *fact
		return &copyFact
	}
	return nil
}

func (w *funcWalker) selectorFact(sel *ast.SelectorExpr, through string) *valueFact {
	// x.releasedField used after the object's last use is the KEEP-001 shape.
	if ident, ok := unparen(sel.X).(*ast.Ident); ok {
		key := w.keyOf(ident)
		if w.hasFinalizer(key) {
			if containsString(w.finalizerFields(key), sel.Sel.Name) {
				w.fieldUses = append(w.fieldUses, fieldUseRecord{
					objKey:  key,
					field:   sel.Sel.Name,
					pos:     sel.Pos(),
					through: through,
				})
				if fact := w.factOf(ident); fact != nil {
					copyFact := *fact
					return &copyFact
				}
				return nil
			}
			w.noteUse(ident)
		}
	}
	return nil
}

func (w *funcWalker) binaryFact(e *ast.BinaryExpr, left, right *valueFact) *valueFact {
	// A uintptr that arithmetic touches keeps its roundtrip origin and its
	// escape state.
	if left != nil && left.kind == kindUintptr {
		copyFact := *left
		copyFact.hasConst = left.hasConst && right != nil && right.hasConst
		return &copyFact
	}
	if right != nil && right.kind == kindUintptr {
		copyFact := *right
		return &copyFact
	}
	fact := &valueFact{}
	fact.bounded = (left != nil && left.bounded) || (right != nil && right.bounded)
	if left != nil && left.hasConst && right != nil && right.hasConst && (e.Op == token.ADD || e.Op == token.SUB || e.Op == token.MUL) {
		fact.hasConst = true
		switch e.Op {
		case token.ADD:
			fact.constVal = left.constVal + right.constVal
		case token.SUB:
			fact.constVal = left.constVal - right.constVal
		case token.MUL:
			fact.constVal = left.constVal * right.constVal
		}
	}
	return fact
}

// walkCall dispatches one call to the pass that knows it.
func (w *funcWalker) walkCall(call *ast.CallExpr, through string) *valueFact {
	if fun, ok := call.Fun.(*ast.Ident); ok && w.isBuiltinName(fun, "uintptr") && len(call.Args) == 1 {
		inner := w.walkExpr(call.Args[0], ctxUintptr)
		return w.uintptrConversion(call, inner)
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if ok {
		switch {
		case w.isPkg(sel.X, "unsafe"):
			switch sel.Sel.Name {
			case "Pointer":
				return w.unsafePointerConversion(call, through)
			case "Add":
				return w.unsafeAdd(call)
			case "Slice":
				return w.unsafeSliceOrString(call, "unsafe.Slice")
			case "String":
				return w.unsafeSliceOrString(call, "unsafe.String")
			case "StringData":
				if len(call.Args) == 1 {
					base := w.walkExpr(call.Args[0], ctxPlain)
					if base != nil && base.aliasBase != nil {
						return &valueFact{kind: kindStringAlias, api: "unsafe.StringData", aliasBase: base.aliasBase}
					}
					if key, ok := w.sliceBaseKey(call.Args[0]); ok {
						return &valueFact{kind: kindStringAlias, api: "unsafe.StringData", aliasBase: key}
					}
				}
				return nil
			}
		case w.isPkg(sel.X, "runtime"):
			switch sel.Sel.Name {
			case "SetFinalizer":
				w.setFinalizer(call)
				return nil
			case "KeepAlive":
				w.keepAliveCall(call)
				return nil
			}
		case w.isMmapPkg(sel.X) && sel.Sel.Name == "Mmap":
			return w.mmapCall(call, sel)
		case w.isMmapPkg(sel.X) && sel.Sel.Name == "Munmap":
			w.munmapCall(call, sel)
			return nil
		case w.isPkg(sel.X, "reflect") && sel.Sel.Name == "NewAt":
			w.walkExprs(call.Args, ctxPlain)
			return &valueFact{kind: kindReflectRaw, api: "reflect.NewAt"}
		case w.isPkg(sel.X, "C"):
			return w.cgoCall(call, sel.Sel.Name)
		}
		// A method named UnsafePointer or UnsafeAddr produces a raw address.
		if sel.Sel.Name == "UnsafePointer" || sel.Sel.Name == "UnsafeAddr" {
			if w.isReflectReceiver(sel) {
				w.walkExpr(sel.X, ctxPlain)
				return &valueFact{kind: kindReflectRaw, api: "Value." + sel.Sel.Name}
			}
		}
	}
	// Any other call: its arguments are uses of the values they mention.
	w.callUses(call, through)
	return nil
}

func (w *funcWalker) walkExprs(exprs []ast.Expr, through string) {
	for _, expr := range exprs {
		w.walkExpr(expr, through)
	}
}

// ---------------------------------------------------------------------------
// uintptr and unsafe.Pointer conversions: PTR-001 and PTR-002
// ---------------------------------------------------------------------------

// uintptrConversion handles uintptr(x). A conversion of an unsafe.Pointer
// produces the roundtrip candidate the PTR-001 rule watches; anything else
// produces a plain uintptr with whatever bound the operand carries.
func (w *funcWalker) uintptrConversion(call *ast.CallExpr, inner *valueFact) *valueFact {
	fact := &valueFact{api: "uintptr"}
	if inner != nil {
		fact.hasConst = inner.hasConst
		fact.constVal = inner.constVal
		fact.bounded = inner.bounded
	}
	if inner != nil && (inner.kind == kindUnsafePointer || w.exprIsPointerValue(call.Args[0])) {
		fact.kind = kindUintptr
		fact.fromPointer = true
		return fact
	}
	// uintptr(uintptrValue) keeps the origin.
	if inner != nil && inner.kind == kindUintptr {
		copyFact := *inner
		return &copyFact
	}
	return fact
}

// unsafePointerConversion handles unsafe.Pointer(x): the conversion back from
// a uintptr that lived in memory is the PTR-001 defect, and an inline
// conversion whose arithmetic no guard bounds is the PTR-002 defect.
func (w *funcWalker) unsafePointerConversion(call *ast.CallExpr, through string) *valueFact {
	if len(call.Args) != 1 {
		return nil
	}
	arg := unparen(call.Args[0])
	// uintptr(...) inline inside the same expression is the allowed shape,
	// whether the conversion is the whole argument or one side of arithmetic
	// around it, unless the operand is a stored uintptr from an earlier
	// conversion, which is the roundtrip through memory.
	if inner := w.inlineUintptrConversion(arg); inner != nil {
		operand := unparen(inner.Args[0])
		if fact := w.factOfExpr(operand); fact != nil && fact.kind == kindUintptr && fact.fromPointer && !fact.hasConst {
			w.reportRoundtrip(fact, call.Pos())
			return &valueFact{kind: kindUnsafePointer}
		}
		// The arithmetic inside an inline conversion is where PTR-002 and
		// REFL-001 live: the offset is the side that is not the pointer
		// conversion, and a side carrying a raw reflect address is the
		// reflect rule's shape.
		if binary, ok := operand.(*ast.BinaryExpr); ok {
			w.checkReflectArithmetic(inner.Args[0], call.Pos(), "uintptr")
			if offset := w.arithOffsetOperand(binary); offset != nil {
				w.checkUnboundedOffset(offset, call.Pos(), "uintptr")
			} else {
				w.walkExpr(binary.X, ctxPointerArith)
				w.walkExpr(binary.Y, ctxPointerArith)
			}
		} else {
			w.walkExpr(operand, ctxPointerArith)
		}
		// Arithmetic at the conversion's own level:
		// unsafe.Pointer(uintptr(p) + n) with the uintptr conversion as one
		// side.
		if binary, ok := arg.(*ast.BinaryExpr); ok {
			w.checkReflectArithmetic(arg, call.Pos(), "uintptr")
			if offset := w.arithOffsetOperand(binary); offset != nil {
				w.checkUnboundedOffset(offset, call.Pos(), "uintptr")
			}
		}
		return &valueFact{kind: kindUnsafePointer}
	}
	// A stored uintptr converted back, whether the walker saw the uintptr
	// made or the type checker says the operand is a uintptr.
	if fact := w.factOfExpr(arg); fact != nil && fact.kind == kindUintptr && fact.fromPointer && !fact.hasConst {
		w.reportRoundtrip(fact, call.Pos())
		return &valueFact{kind: kindUnsafePointer}
	}
	if w.valueIsUintptr(arg) {
		w.report("GOLEM-MS-PTR-001", 119, "unsafe.Pointer", call.Pos(), []model.MemorySafetyFlowStep{
			w.step(call.Pos(), "convert-back", "unsafe.Pointer"),
		})
		return &valueFact{kind: kindUnsafePointer}
	}
	inner := w.walkExpr(arg, ctxUnsafePointer)
	fact := &valueFact{kind: kindUnsafePointer, api: "unsafe.Pointer"}
	if inner != nil && inner.aliasBase != nil {
		fact.aliasBase = inner.aliasBase
	}
	return fact
}

// inlineUintptrConversion returns the uintptr(...) call of an inline
// conversion: either the argument is that call itself, or it is arithmetic
// with such a call on one side, which is the shape the unsafe rules allow.
func (w *funcWalker) inlineUintptrConversion(arg ast.Expr) *ast.CallExpr {
	switch e := arg.(type) {
	case *ast.CallExpr:
		if w.isUintptrCall(e) && len(e.Args) == 1 {
			return e
		}
	case *ast.BinaryExpr:
		if call, ok := unparen(e.X).(*ast.CallExpr); ok && w.isUintptrCall(call) && len(call.Args) == 1 {
			return call
		}
		if call, ok := unparen(e.Y).(*ast.CallExpr); ok && w.isUintptrCall(call) && len(call.Args) == 1 {
			return call
		}
	}
	return nil
}

func (w *funcWalker) reportRoundtrip(fact *valueFact, pos token.Pos) {
	flow := []model.MemorySafetyFlowStep{}
	if fact.escaped && fact.escapedPos.IsValid() {
		flow = append(flow, w.step(fact.escapedPos, "escape", "uintptr"))
	}
	flow = append(flow, w.step(pos, "convert-back", "unsafe.Pointer"))
	w.report("GOLEM-MS-PTR-001", 119, "unsafe.Pointer", pos, flow)
}

// arithOffsetOperand returns the operand of an arithmetic expression that is
// not the uintptr-from-pointer conversion, which is the offset side.
func (w *funcWalker) arithOffsetOperand(binary *ast.BinaryExpr) ast.Expr {
	switch binary.Op {
	case token.ADD, token.SUB, token.XOR, token.AND_NOT:
	default:
		return nil
	}
	leftIsPointer := w.isUintptrFromPointer(unparen(binary.X))
	rightIsPointer := w.isUintptrFromPointer(unparen(binary.Y))
	switch {
	case leftIsPointer && !rightIsPointer:
		return binary.Y
	case rightIsPointer && !leftIsPointer:
		return binary.X
	}
	return nil
}

// isUintptrFromPointer reports whether the expression is a uintptr conversion
// whose argument is an unsafe.Pointer or a pointer-valued expression.
func (w *funcWalker) isUintptrFromPointer(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || !w.isUintptrCall(call) || len(call.Args) != 1 {
		return false
	}
	inner := unparen(call.Args[0])
	return w.exprIsPointerValue(inner) || w.isUnsafePointerConversion(inner)
}

// isUnsafePointerConversion reports whether the expression is a call to
// unsafe.Pointer.
func (w *funcWalker) isUnsafePointerConversion(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && w.isPkg(sel.X, "unsafe") && sel.Sel.Name == "Pointer"
}

func (w *funcWalker) exprIsPointerValue(expr ast.Expr) bool {
	if fact := w.factOfExpr(expr); fact != nil && fact.kind == kindUnsafePointer {
		return true
	}
	if t := w.valueType(expr); t != nil && t.Underlying() == types.Typ[types.UnsafePointer] {
		return true
	}
	return false
}

// valueIsUintptr reports whether the expression is a uintptr the walker did
// not see produced: a parameter, a global, a field or a call result the type
// checker types as uintptr. A constant is not a roundtrip.
func (w *funcWalker) valueIsUintptr(expr ast.Expr) bool {
	if fact := w.factOfExpr(expr); fact != nil {
		if fact.hasConst || fact.kind != kindUintptr {
			return false
		}
		return true
	}
	t := w.valueType(expr)
	return t != nil && t.Underlying() == types.Typ[types.Uintptr]
}

func (w *funcWalker) isUintptrCall(call *ast.CallExpr) bool {
	fun, ok := call.Fun.(*ast.Ident)
	return ok && w.isBuiltinName(fun, "uintptr")
}

// unsafeAdd handles unsafe.Add(p, n): an offset no guard bounds by the object
// extent is the PTR-002 defect, and a base holding a raw reflect address is
// the REFL-001 defect.
func (w *funcWalker) unsafeAdd(call *ast.CallExpr) *valueFact {
	if len(call.Args) != 2 {
		return nil
	}
	base := w.walkExpr(call.Args[0], ctxPointerArith)
	w.checkReflectArithmetic(call.Args[0], call.Pos(), "unsafe.Add")
	w.checkUnboundedOffset(call.Args[1], call.Pos(), "unsafe.Add")
	if base != nil && base.kind == kindReflectRaw {
		w.reportReflectRaw(base, call.Pos(), "unsafe.Add")
	}
	return &valueFact{kind: kindUnsafePointer, api: "unsafe.Add"}
}

// unsafeSliceOrString handles unsafe.Slice and unsafe.String, whose length no
// guard bounds is the SLICE-001 defect and whose base may carry a raw reflect
// address. A string built over a byte slice also starts the alias the STR-001
// rule watches.
func (w *funcWalker) unsafeSliceOrString(call *ast.CallExpr, api string) *valueFact {
	if len(call.Args) != 2 {
		return nil
	}
	base := w.walkExpr(call.Args[0], ctxPointerArith)
	w.checkReflectArithmetic(call.Args[0], call.Pos(), api)
	if raw := w.rawPointerFact(call.Args[0]); raw != nil {
		w.reportReflectRaw(raw, call.Pos(), api)
	}
	w.checkUnboundedOffset(call.Args[1], call.Pos(), api)
	if api == "unsafe.String" {
		fact := &valueFact{kind: kindStringAlias, api: api}
		if base != nil && base.aliasBase != nil {
			fact.aliasBase = base.aliasBase
		} else if key, ok := w.sliceBaseKey(call.Args[0]); ok {
			fact.aliasBase = key
		}
		return fact
	}
	return &valueFact{kind: kindUnsafePointer, api: api}
}

// reportReflectRaw fires REFL-001: a raw address from the reflect API in the
// fact reached pointer arithmetic or unsafe.Slice.
func (w *funcWalker) reportReflectRaw(fact *valueFact, pos token.Pos, api string) {
	flow := []model.MemorySafetyFlowStep{
		w.step(pos, "raw-pointer", fact.api),
		w.step(pos, "pointer-arithmetic", api),
	}
	w.report("GOLEM-MS-REFL-001", 119, fact.api, pos, flow)
}

// checkReflectArithmetic fires REFL-001 for arithmetic over a raw reflect
// address inside an inline conversion, where the unsafe.Add base check does
// not reach.
func (w *funcWalker) checkReflectArithmetic(expr ast.Expr, pos token.Pos, api string) {
	binary, ok := unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return
	}
	for _, side := range []ast.Expr{binary.X, binary.Y} {
		if raw := w.rawPointerFact(side); raw != nil {
			w.reportReflectRaw(raw, pos, api)
			return
		}
	}
}

// rawPointerFact resolves the fact behind a pointer expression, unwrapping
// the conversions that wrap it: unsafe.Pointer(x), uintptr(x) and type
// conversions spelled (*T)(x).
func (w *funcWalker) rawPointerFact(expr ast.Expr) *valueFact {
	for depth := 0; depth < 8 && expr != nil; depth++ {
		switch e := unparen(expr).(type) {
		case *ast.CallExpr:
			if len(e.Args) == 1 && (w.isUnsafePointerConversion(e) || w.isUintptrCall(e) || isTypeConversionCall(e)) {
				expr = e.Args[0]
				continue
			}
			return nil
		case *ast.Ident:
			fact := w.factOf(e)
			if fact != nil && fact.kind == kindReflectRaw {
				return fact
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// isTypeConversionCall reports whether the call's function is a parenthesised
// type, the spelling a conversion to a pointer type uses: (*byte)(p).
func isTypeConversionCall(call *ast.CallExpr) bool {
	_, ok := call.Fun.(*ast.ParenExpr)
	return ok
}

// checkUnboundedOffset reports PTR-002 or SLICE-001 when the offset or length
// expression is not a constant, not a len or cap or Sizeof result, and not a
// variable a guard bounds.
func (w *funcWalker) checkUnboundedOffset(expr ast.Expr, pos token.Pos, api string) {
	fact := w.walkExpr(expr, ctxPointerArith)
	if fact != nil && (fact.hasConst || fact.bounded) {
		return
	}
	if w.extentOperand(expr) {
		return
	}
	ruleID, cwe := "GOLEM-MS-PTR-002", 823
	if api == "unsafe.Slice" || api == "unsafe.String" {
		ruleID, cwe = "GOLEM-MS-SLICE-001", 125
	}
	w.report(ruleID, cwe, api, pos, []model.MemorySafetyFlowStep{
		w.step(pos, "guard-missing", api),
	})
}

// ---------------------------------------------------------------------------
// mmap: MMAP-001
// ---------------------------------------------------------------------------

func (w *funcWalker) mmapCall(call *ast.CallExpr, sel *ast.SelectorExpr) *valueFact {
	w.walkExprs(call.Args, ctxPlain)
	api := w.pkgPathOf(sel.X) + ".Mmap"
	w.allocIDs++
	w.allocs[w.allocIDs] = &allocRecord{api: api, family: "mapping", allocPos: call.Pos(), state: stateAllocated}
	return &valueFact{kind: kindMapping, api: api, allocID: w.allocIDs}
}

func (w *funcWalker) munmapCall(call *ast.CallExpr, sel *ast.SelectorExpr) *valueFact {
	if len(call.Args) != 1 {
		return nil
	}
	api := w.pkgPathOf(sel.X) + ".Munmap"
	if key, ok := w.pointerTargetKey(call.Args[0]); ok {
		if f := w.factOfKey(key); f != nil && f.allocID != 0 {
			if rec, ok := w.allocs[f.allocID]; ok {
				if rec.state == stateFreed {
					w.reportMappingUse(rec, api, call.Pos())
				}
				rec.state = stateFreed
				rec.lastFreePos = call.Pos()
				rec.freeAPI = api
			}
		}
	}
	return nil
}

// checkMappingUse reports MMAP-001 for a use of unmapped memory.
func (w *funcWalker) checkMappingUse(expr ast.Expr, pos token.Pos) {
	if key, ok := w.pointerTargetKey(expr); ok {
		if f := w.factOfKey(key); f != nil && f.kind == kindMapping && f.allocID != 0 {
			if rec, ok := w.allocs[f.allocID]; ok && rec.state == stateFreed {
				w.reportMappingUse(rec, rec.api, pos)
			}
		}
	}
}

func (w *funcWalker) reportMappingUse(rec *allocRecord, api string, pos token.Pos) {
	flow := []model.MemorySafetyFlowStep{w.step(rec.allocPos, "mmap", rec.api)}
	if rec.lastFreePos.IsValid() {
		flow = append(flow, w.step(rec.lastFreePos, "munmap", rec.freeAPI))
	}
	flow = append(flow, w.step(pos, "use-after-unmap", api))
	w.report("GOLEM-MS-MMAP-001", 416, api, pos, flow)
}

// ---------------------------------------------------------------------------
// cgo: CGO-001, CGO-002 and CGO-003
// ---------------------------------------------------------------------------

// cgoCall classifies one C.f call. CString, CBytes, malloc and calloc are the
// helpers that allocate, GoString, GoStringN, GoBytes and realloc the ones
// that read, and free releases; every other C.f goes to a real C function,
// whose arguments the CGO-003 rule checks.
func (w *funcWalker) cgoCall(call *ast.CallExpr, name string) *valueFact {
	switch name {
	case "CString", "CBytes", "malloc", "calloc":
		w.walkExprs(call.Args, ctxCgo)
		return w.newAlloc(call, "C."+name, "c")
	case "GoString", "GoStringN", "GoBytes", "realloc":
		w.checkArgsUseAfterFree(call.Args, call.Pos(), "C."+name)
		w.walkExprs(call.Args, ctxCgo)
		return nil
	case "free":
		w.freeCall(call, "C.free")
		return nil
	}
	// A real C function. Its Go-pointer arguments are the CGO-003 shape, and
	// its arguments are uses for the CGO-002 state machine.
	w.checkArgsGoPointers(call, "C."+name)
	w.checkArgsUseAfterFree(call.Args, call.Pos(), "C."+name)
	w.walkExprs(call.Args, ctxCgo)
	return nil
}

func (w *funcWalker) newAlloc(call *ast.CallExpr, api string, family string) *valueFact {
	w.allocIDs++
	w.allocs[w.allocIDs] = &allocRecord{api: api, family: family, allocPos: call.Pos(), state: stateAllocated}
	return &valueFact{kind: kindC, api: api, allocID: w.allocIDs}
}

// freeCall records the release of C memory, or the second release of it.
func (w *funcWalker) freeCall(call *ast.CallExpr, api string) {
	if len(call.Args) != 1 {
		return
	}
	if key, ok := w.pointerTargetKey(call.Args[0]); ok {
		if f := w.factOfKey(key); f != nil && f.allocID != 0 {
			if rec, ok := w.allocs[f.allocID]; ok && rec.family == "c" {
				if rec.state == stateFreed {
					flow := []model.MemorySafetyFlowStep{
						w.step(rec.allocPos, "alloc", rec.api),
						w.step(rec.lastFreePos, "free", rec.freeAPI),
						w.step(call.Pos(), "double-free", api),
					}
					w.report("GOLEM-MS-CGO-002", 415, api, call.Pos(), flow)
				}
				rec.state = stateFreed
				rec.lastFreePos = call.Pos()
				rec.freeAPI = api
			}
		}
	}
	w.walkExprs(call.Args, ctxCgo)
}

// checkArgsUseAfterFree reports CGO-002 for every argument that reads memory
// an earlier C.free already released.
func (w *funcWalker) checkArgsUseAfterFree(args []ast.Expr, pos token.Pos, api string) {
	for _, arg := range args {
		if key, ok := w.pointerTargetKey(arg); ok {
			if f := w.factOfKey(key); f != nil && f.allocID != 0 {
				if rec, ok := w.allocs[f.allocID]; ok && rec.family == "c" && rec.state == stateFreed {
					flow := []model.MemorySafetyFlowStep{
						w.step(rec.allocPos, "alloc", rec.api),
						w.step(rec.lastFreePos, "free", rec.freeAPI),
						w.step(pos, "use-after-free", api),
					}
					w.report("GOLEM-MS-CGO-002", 416, api, pos, flow)
				}
			}
		}
	}
}

// checkArgsGoPointers reports CGO-003 for arguments that hand C a view into
// Go memory holding Go pointers.
func (w *funcWalker) checkArgsGoPointers(call *ast.CallExpr, api string) {
	for _, arg := range call.Args {
		if !w.pointerRiskOfValue(arg) {
			continue
		}
		w.report("GOLEM-MS-CGO-003", 119, api, call.Pos(), []model.MemorySafetyFlowStep{
			w.step(call.Pos(), "go-pointer", "unsafe.Pointer"),
		})
		return
	}
}

// pointerTargetKey resolves the variable a C-pointer expression names,
// unwrapping the unsafe.Pointer conversion the cgo calls spell around it.
func (w *funcWalker) pointerTargetKey(expr ast.Expr) (any, bool) {
	switch e := unparen(expr).(type) {
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && w.isPkg(sel.X, "unsafe") && sel.Sel.Name == "Pointer" && len(e.Args) == 1 {
			return w.pointerTargetKey(e.Args[0])
		}
		if w.isUintptrCall(e) && len(e.Args) == 1 {
			return w.pointerTargetKey(e.Args[0])
		}
	case *ast.Ident:
		if e.Name == "_" {
			return nil, false
		}
		return w.keyOf(e), true
	}
	return nil, false
}

// ---------------------------------------------------------------------------
// leaks, finalizers, aliases
// ---------------------------------------------------------------------------

// checkLeaks reports CGO-001 for every C allocation still live on the paths
// that end here.
func (w *funcWalker) checkLeaks() {
	for _, rec := range w.allocs {
		if rec.family != "c" || rec.escaped || rec.deferFreed || rec.reported {
			continue
		}
		if rec.state == stateAllocated || rec.state == stateMaybeFreed {
			rec.reported = true
			w.report("GOLEM-MS-CGO-001", 401, rec.api, rec.allocPos, []model.MemorySafetyFlowStep{
				w.step(rec.allocPos, "alloc", rec.api),
			})
		}
	}
}

// setFinalizer records the object and the fields its finalizer releases.
func (w *funcWalker) setFinalizer(call *ast.CallExpr) {
	if len(call.Args) != 2 {
		return
	}
	obj, ok := unparen(call.Args[0]).(*ast.Ident)
	if !ok {
		w.walkExprs(call.Args, ctxPlain)
		return
	}
	fields := w.finalizerReleasedFields(call.Args[1])
	w.finalizers = append(w.finalizers, &finalizerRecord{objKey: w.keyOf(obj), fields: fields, setPos: call.Pos()})
	w.noteUse(obj)
}

// finalizerReleasedFields lists the field names a finalizer function releases
// through C.free or Munmap. A named function outside the body is a recorded
// gap: only a function literal's body is readable here.
func (w *funcWalker) finalizerReleasedFields(fn ast.Expr) []string {
	lit, ok := unparen(fn).(*ast.FuncLit)
	if !ok {
		return nil
	}
	var fields []string
	ast.Inspect(lit.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		release := (w.isPkg(sel.X, "C") && sel.Sel.Name == "free") || (w.isMmapPkg(sel.X) && sel.Sel.Name == "Munmap")
		if !release {
			return true
		}
		// The release target is the field behind the unsafe.Pointer
		// conversion the call spells around it.
		target := unparen(call.Args[0])
		if inner, ok := target.(*ast.CallExpr); ok && w.isUnsafePointerConversion(inner) {
			target = unparen(inner.Args[0])
		}
		if field, ok := target.(*ast.SelectorExpr); ok {
			fields = append(fields, field.Sel.Name)
		}
		return true
	})
	return fields
}

func (w *funcWalker) keepAliveCall(call *ast.CallExpr) {
	if len(call.Args) != 1 {
		return
	}
	if obj, ok := unparen(call.Args[0]).(*ast.Ident); ok {
		w.keepAlive[w.keyOf(obj)] = call.Pos()
	}
	w.walkExprs(call.Args, ctxPlain)
}

func (w *funcWalker) hasFinalizer(key any) bool {
	for i := range w.finalizers {
		if w.finalizers[i].objKey == key {
			return true
		}
	}
	return false
}

func (w *funcWalker) finalizerFields(key any) []string {
	for i := range w.finalizers {
		if w.finalizers[i].objKey == key {
			return w.finalizers[i].fields
		}
	}
	return nil
}

// checkFinalizerUses reports KEEP-001: a released field used through uintptr,
// an unsafe.Pointer conversion, a cgo call or a syscall after the object's
// last use, with no runtime.KeepAlive holding the object across it.
func (w *funcWalker) checkFinalizerUses() {
	for _, fin := range w.finalizers {
		if alive, ok := w.keepAlive[fin.objKey]; ok && alive >= fin.setPos {
			continue
		}
		last := w.lastUse[fin.objKey]
		if last == token.NoPos {
			last = fin.setPos
		}
		for _, use := range w.fieldUses {
			if use.objKey != fin.objKey || !containsString(fin.fields, use.field) {
				continue
			}
			if use.through == ctxPlain || use.pos <= last {
				continue
			}
			flow := []model.MemorySafetyFlowStep{
				w.step(fin.setPos, "finalizer", "runtime.SetFinalizer"),
				w.step(use.pos, "use-after-free", "uintptr"),
			}
			w.report("GOLEM-MS-KEEP-001", 416, "runtime.SetFinalizer", use.pos, flow)
			break
		}
	}
}

// checkAliasWrite reports STR-001 when a write touches a byte slice a string
// still aliases.
func (w *funcWalker) checkAliasWrite(lhs ast.Expr, stmt ast.Stmt) {
	index, ok := unparen(lhs).(*ast.IndexExpr)
	if !ok {
		return
	}
	key, ok := w.sliceBaseKey(index.X)
	if !ok {
		return
	}
	for _, alias := range w.aliases {
		if alias.baseKey != key {
			continue
		}
		if !w.usedAfter(alias.aliasKey, stmt.Pos()) {
			continue
		}
		flow := []model.MemorySafetyFlowStep{
			w.step(alias.created, "alias", "unsafe.String"),
			w.step(stmt.Pos(), "write", "slice write"),
		}
		w.report("GOLEM-MS-STR-001", 664, "unsafe.String", stmt.Pos(), flow)
	}
}

// sliceBaseKey resolves the slice variable an alias or a write names,
// unwrapping an address-of of its first element.
func (w *funcWalker) sliceBaseKey(expr ast.Expr) (any, bool) {
	switch e := unparen(expr).(type) {
	case *ast.Ident:
		if e.Name == "_" {
			return nil, false
		}
		return w.keyOf(e), true
	case *ast.IndexExpr:
		return w.sliceBaseKey(e.X)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return w.sliceBaseKey(e.X)
		}
	}
	return nil, false
}

// usedAfter scans the function for a use of the variable after pos.
func (w *funcWalker) usedAfter(key any, pos token.Pos) bool {
	for _, stmt := range w.stmts {
		if stmt.Pos() <= pos {
			continue
		}
		if w.referencesKey(stmt, key) {
			return true
		}
	}
	return false
}

func (w *funcWalker) referencesKey(node ast.Node, key any) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if ident, ok := n.(*ast.Ident); ok && w.keyOf(ident) == key {
			found = true
			return false
		}
		return true
	})
	return found
}

// ---------------------------------------------------------------------------
// other calls: uses and escapes
// ---------------------------------------------------------------------------

// callUses walks the arguments of an unrecognised call. Arguments are uses
// for the use-after-free and use-after-unmap rules, and escapes for a
// uintptr, unless the call is one of the syscall wrappers the unsafe rules
// allow conversions in.
func (w *funcWalker) callUses(call *ast.CallExpr, through string) {
	if w.isSyscallWrapper(call) {
		for _, arg := range call.Args {
			w.walkExpr(arg, ctxSyscall)
		}
		return
	}
	for _, arg := range call.Args {
		if key, ok := w.pointerTargetKey(arg); ok {
			w.checkUseAfterFreeByKey(key, call.Pos())
		}
		fact := w.walkExpr(arg, through)
		// A uintptr passed into another function outlives the expression,
		// which is the escape the PTR-001 rule records. The raw syscall
		// wrappers are excluded above, as the unsafe documentation allows.
		if ident, ok := unparen(arg).(*ast.Ident); ok && fact != nil && fact.kind == kindUintptr && fact.fromPointer {
			if stored := w.factOf(ident); stored != nil && stored.kind == kindUintptr {
				stored.escaped = true
				stored.escapedPos = arg.Pos()
			}
		}
	}
}

// checkUseAfterFreeByKey reports the use of released C or mapped memory that
// an argument mentions.
func (w *funcWalker) checkUseAfterFreeByKey(key any, pos token.Pos) {
	f := w.factOfKey(key)
	if f == nil || f.allocID == 0 {
		return
	}
	rec, ok := w.allocs[f.allocID]
	if !ok || rec.state != stateFreed {
		return
	}
	switch rec.family {
	case "c":
		flow := []model.MemorySafetyFlowStep{
			w.step(rec.allocPos, "alloc", rec.api),
			w.step(rec.lastFreePos, "free", rec.freeAPI),
			w.step(pos, "use-after-free", rec.api),
		}
		w.report("GOLEM-MS-CGO-002", 416, rec.api, pos, flow)
	case "mapping":
		w.reportMappingUse(rec, rec.api, pos)
	}
}

// isSyscallWrapper reports whether the call is one of the raw syscall
// wrappers the unsafe.Pointer rules allow conversions in.
func (w *funcWalker) isSyscallWrapper(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	path := w.pkgPathOf(sel.X)
	if path != "syscall" && path != "golang.org/x/sys/unix" {
		return false
	}
	switch sel.Sel.Name {
	case "Syscall", "Syscall6", "Syscall9", "RawSyscall", "RawSyscall6", "SyscallPtr":
		return true
	}
	return false
}

// markEscape records that a stored value escaped the function's own scope: a
// uintptr from an unsafe.Pointer outlives the expression there, and a
// retained allocation is not this function's leak.
func (w *funcWalker) markEscape(rhs ast.Expr, fact *valueFact, pos token.Pos) {
	if fact != nil && fact.kind == kindUintptr && fact.fromPointer {
		if ident, ok := unparen(rhs).(*ast.Ident); ok {
			if stored := w.factOf(ident); stored != nil && stored.kind == kindUintptr {
				stored.escaped = true
				stored.escapedPos = pos
			}
		}
	}
	if fact != nil && fact.allocID != 0 {
		if rec, ok := w.allocs[fact.allocID]; ok {
			rec.escaped = true
		}
	}
}

// ---------------------------------------------------------------------------
// keys, facts, packages
// ---------------------------------------------------------------------------

func (w *funcWalker) keyOf(ident *ast.Ident) any {
	if obj := w.objectOf(ident); obj != nil {
		return obj
	}
	return identKey(ident.Name)
}

func identKey(name string) string { return "n:" + name }

func (w *funcWalker) objectOf(ident *ast.Ident) types.Object {
	if w.info != nil {
		if obj, ok := w.info.Uses[ident]; ok {
			return obj
		}
		if obj, ok := w.info.Defs[ident]; ok {
			return obj
		}
	}
	return nil
}

func (w *funcWalker) setFact(ident *ast.Ident, fact *valueFact) {
	key := w.keyOf(ident)
	if fact == nil {
		delete(w.facts, key)
		return
	}
	copyFact := *fact
	w.facts[key] = &copyFact
}

func (w *funcWalker) factOf(ident *ast.Ident) *valueFact {
	if fact, ok := w.facts[w.keyOf(ident)]; ok {
		return fact
	}
	return nil
}

func (w *funcWalker) factOfKey(key any) *valueFact {
	if fact, ok := w.facts[key]; ok {
		return fact
	}
	return nil
}

func (w *funcWalker) factOfExpr(expr ast.Expr) *valueFact {
	if ident, ok := unparen(expr).(*ast.Ident); ok {
		return w.factOf(ident)
	}
	return nil
}

func (w *funcWalker) noteUse(ident *ast.Ident) {
	key := w.keyOf(ident)
	if !w.hasFinalizer(key) {
		return
	}
	w.lastUse[key] = ident.Pos()
}

// isBuiltinName reports whether ident denotes the universe name, through the
// type checker when possible and by spelling otherwise.
func (w *funcWalker) isBuiltinName(ident *ast.Ident, name string) bool {
	if ident.Name != name {
		return false
	}
	if obj := w.objectOf(ident); obj != nil {
		if _, isBuiltin := obj.(*types.Builtin); isBuiltin {
			return true
		}
		typeName, isType := obj.(*types.TypeName)
		return isType && typeName.Pkg() == nil
	}
	return true
}

// isPkg reports whether the expression names the package with the given path,
// through the type checker when possible and through the file's imports
// otherwise.
func (w *funcWalker) isPkg(expr ast.Expr, path string) bool {
	return w.pkgPathOf(expr) == path
}

func (w *funcWalker) isMmapPkg(expr ast.Expr) bool {
	path := w.pkgPathOf(expr)
	return path == "syscall" || path == "golang.org/x/sys/unix" || path == "golang.org/x/sys/windows"
}

// pkgPathOf resolves the import path a package identifier names.
func (w *funcWalker) pkgPathOf(expr ast.Expr) string {
	ident, ok := unparen(expr).(*ast.Ident)
	if !ok {
		return ""
	}
	if w.info != nil && w.info.Uses != nil {
		if obj, ok := w.info.Uses[ident]; ok {
			if pkgName, ok := obj.(*types.PkgName); ok && pkgName.Imported() != nil && pkgName.Imported().Path() != "" {
				return pkgName.Imported().Path()
			}
			// A package the importer could not resolve falls through to the
			// file's import list, which still knows the path it named.
		}
	}
	if path, ok := w.imports[ident.Name]; ok {
		return path
	}
	return ""
}

// isReflectReceiver reports whether the selector is a method on
// reflect.Value, through the type checker when possible.
func (w *funcWalker) isReflectReceiver(sel *ast.SelectorExpr) bool {
	if w.info != nil && w.info.Selections != nil {
		if selection, ok := w.info.Selections[sel]; ok && selection.Recv() != nil {
			if named, ok := selection.Recv().(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
				return named.Obj().Pkg().Path() == "reflect" && named.Obj().Name() == "Value"
			}
		}
	}
	// Without type information the method names are distinctive enough to
	// stand on their own; the rules that consume the facts fire only when
	// the value reaches pointer arithmetic.
	return true
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func unparen(expr ast.Expr) ast.Expr {
	for {
		if paren, ok := expr.(*ast.ParenExpr); ok {
			expr = paren.X
			continue
		}
		return expr
	}
}

// ---------------------------------------------------------------------------
// The fake C package's types
// ---------------------------------------------------------------------------

// fakeCPackage is the stand-in `import "C"` package. Every type in it is a
// scalar, which is what the pointer-containment checks need to tell C memory
// from Go memory.
var fakeCPackage = types.NewPackage("C", "C")

// namedFakeCType returns a named scalar type of the fake C package for name,
// so a signature such as *C.char keeps its meaning as a pointer into C
// memory.
func namedFakeCType(name string) types.Type {
	obj := types.NewTypeName(token.NoPos, fakeCPackage, name, nil)
	var underlying types.Type
	switch name {
	case "char", "int8", "schar":
		underlying = types.Typ[types.Int8]
	case "uchar", "uint8":
		underlying = types.Typ[types.Uint8]
	case "short", "int16":
		underlying = types.Typ[types.Int16]
	case "ushort", "uint16":
		underlying = types.Typ[types.Uint16]
	case "int", "int32", "long", "longlong", "ptrdiff", "ssizet":
		underlying = types.Typ[types.Int32]
	case "uint", "uint32", "ulong", "ulonglong", "sizet":
		underlying = types.Typ[types.Uint32]
	case "intptr", "uintptrt":
		underlying = types.Typ[types.Uintptr]
	case "float", "float32":
		underlying = types.Typ[types.Float32]
	case "double", "float64":
		underlying = types.Typ[types.Float64]
	default:
		// An unknown C type is treated as an opaque scalar, which is what
		// the pointer-containment checks assume of C memory.
		underlying = types.Typ[types.Uint8]
	}
	return types.NewNamed(obj, underlying, nil)
}
