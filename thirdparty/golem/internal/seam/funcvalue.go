package seam

import (
	"go/token"
	"go/types"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Calls through function values.
//
// A call such as `fs[0](x)`, `F(plain)(x)` or `seq(body)` has no static callee.
// funcTargets answers which functions such a value can hold, by following the
// SSA definitions of that one value: conversions, phi nodes, variables, the
// results of static calls, and the elements stored into a slice, array, map or
// channel. Only functions that are actually stored or returned are candidates.
// Nothing is matched by signature alone, and the set is capped.
//
// A range-over-func loop compiles to a call of the iterator with a synthesized
// yield function as its argument, so the same machinery carries taint into the
// loop body. Two summary effects describe that: Invokes, "this function calls
// its input N with these arguments", and FreeWrites, "this function writes
// this into the variable it captured as input N". Inputs are numbered as the
// parameters followed by the free variables.

const (
	// maxFuncTargets bounds the functions one call site may dispatch to.
	maxFuncTargets = 16
	// maxFuncDepth bounds the definition chain followed to find them.
	maxFuncDepth = 12
	// maxInvokeDepth bounds callbacks that call further callbacks.
	maxInvokeDepth = 4
)

type funcTarget struct {
	fn      *ssa.Function
	closure *ssa.MakeClosure
}

// freeWriteKey names one location behind a captured variable.
type freeWriteKey struct {
	input  int
	suffix string
	// channel marks a send on a captured channel.
	channel bool
}

type funcResolver struct {
	seen  map[ssa.Value]bool
	found map[funcTarget]bool
}

// funcTargets returns the functions the function value v can hold.
func (e *Engine) funcTargets(v ssa.Value) []funcTarget {
	if cached, ok := e.targetCache[v]; ok {
		return cached
	}
	r := &funcResolver{seen: map[ssa.Value]bool{}, found: map[funcTarget]bool{}}
	e.resolveValue(r, v, 0)
	out := sortTargets(r.found, v.Type())
	e.targetCache[v] = out
	return out
}

// funcTargetsAt returns the functions held in the variable at address addr.
func (e *Engine) funcTargetsAt(addr ssa.Value) []funcTarget {
	ptr, ok := addr.Type().Underlying().(*types.Pointer)
	if !ok {
		return nil
	}
	r := &funcResolver{seen: map[ssa.Value]bool{}, found: map[funcTarget]bool{}}
	e.resolveCell(r, addr, 0)
	return sortTargets(r.found, ptr.Elem())
}

func sortTargets(found map[funcTarget]bool, typ types.Type) []funcTarget {
	want, ok := typ.Underlying().(*types.Signature)
	if !ok || len(found) == 0 {
		return nil
	}
	out := make([]funcTarget, 0, len(found))
	for t := range found {
		// A container of `any` can hold functions of several shapes.
		if len(t.fn.Params) == want.Params().Len()+receiverCount(t.fn) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].fn.String(), out[j].fn.String()
		if a != b {
			return a < b
		}
		return closurePos(out[i]) < closurePos(out[j])
	})
	if len(out) > maxFuncTargets {
		out = out[:maxFuncTargets]
	}
	return out
}

// receiverCount is 1 for a method used as a method expression, whose receiver
// is an SSA parameter.
func receiverCount(fn *ssa.Function) int {
	if fn.Signature.Recv() != nil {
		return 1
	}
	return 0
}

func closurePos(t funcTarget) token.Pos {
	if t.closure == nil {
		return token.NoPos
	}
	return t.closure.Pos()
}

func (e *Engine) resolveValue(r *funcResolver, v ssa.Value, depth int) {
	if v == nil || depth > maxFuncDepth || r.seen[v] {
		return
	}
	r.seen[v] = true
	switch x := v.(type) {
	case *ssa.Function:
		if fn := e.throughLinkname(x); fn != nil && len(fn.Blocks) > 0 {
			r.found[funcTarget{fn: fn}] = true
		}
	case *ssa.MakeClosure:
		if fn, ok := x.Fn.(*ssa.Function); ok && len(fn.Blocks) > 0 {
			r.found[funcTarget{fn: fn, closure: x}] = true
		}
	case *ssa.ChangeType:
		e.resolveValue(r, x.X, depth+1)
	case *ssa.MakeInterface:
		e.resolveValue(r, x.X, depth+1)
	case *ssa.TypeAssert:
		e.resolveValue(r, x.X, depth+1)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			e.resolveValue(r, edge, depth+1)
		}
	case *ssa.Call:
		e.resolveResult(r, x, 0, depth)
	case *ssa.Extract:
		switch tuple := x.Tuple.(type) {
		case *ssa.Call:
			e.resolveResult(r, tuple, x.Index, depth)
		case *ssa.Lookup:
			if x.Index == 0 {
				e.resolveElements(r, tuple.X, depth+1)
			}
		case *ssa.UnOp:
			if x.Index == 0 && tuple.Op == token.ARROW {
				e.resolveElements(r, tuple.X, depth+1)
			}
		case *ssa.Next:
			if iter, ok := tuple.Iter.(*ssa.Range); ok && x.Index == 2 {
				e.resolveElements(r, iter.X, depth+1)
			}
		}
	case *ssa.UnOp:
		switch x.Op {
		case token.MUL:
			e.resolveCell(r, x.X, depth+1)
		case token.ARROW:
			e.resolveElements(r, x.X, depth+1)
		}
	case *ssa.Lookup:
		e.resolveElements(r, x.X, depth+1)
	case *ssa.Index:
		e.resolveElements(r, x.X, depth+1)
	case *ssa.FreeVar:
		if binding := bindingOf(x); binding != nil {
			e.resolveValue(r, binding, depth+1)
		}
	}
}

// resolveResult follows result index of a static call to what the callee
// returns there.
func (e *Engine) resolveResult(r *funcResolver, call *ssa.Call, index, depth int) {
	callee := e.throughLinkname(call.Call.StaticCallee())
	// What the standard library returns is described by the model database.
	// Its closures are not entered.
	if callee == nil || e.isStandardFunction(callee) {
		return
	}
	for _, block := range callee.Blocks {
		for _, instr := range block.Instrs {
			if ret, ok := instr.(*ssa.Return); ok && index < len(ret.Results) {
				e.resolveValue(r, ret.Results[index], depth+1)
			}
		}
	}
}

// resolveCell follows the values stored into the variable at addr.
func (e *Engine) resolveCell(r *funcResolver, addr ssa.Value, depth int) {
	if addr == nil || depth > maxFuncDepth {
		return
	}
	switch a := addr.(type) {
	case *ssa.Alloc:
		for _, ref := range referrers(a) {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == a {
				e.resolveValue(r, store.Val, depth+1)
			}
		}
	case *ssa.Global:
		for _, val := range e.globalStores(a) {
			e.resolveValue(r, val, depth+1)
		}
	case *ssa.IndexAddr:
		e.resolveElements(r, a.X, depth+1)
	case *ssa.FreeVar:
		if binding := bindingOf(a); binding != nil {
			e.resolveCell(r, binding, depth+1)
		}
	}
}

// resolveElements follows the values put into the container c.
func (e *Engine) resolveElements(r *funcResolver, c ssa.Value, depth int) {
	if c == nil || depth > maxFuncDepth || r.seen[c] {
		return
	}
	r.seen[c] = true
	e.resolveStoredInto(r, c, depth)
	switch x := c.(type) {
	case *ssa.Slice:
		e.resolveElements(r, x.X, depth+1)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			e.resolveElements(r, edge, depth+1)
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "append" {
			for _, arg := range x.Call.Args {
				e.resolveElements(r, arg, depth+1)
			}
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return
		}
		switch cell := x.X.(type) {
		case *ssa.Alloc:
			for _, ref := range referrers(cell) {
				switch y := ref.(type) {
				case *ssa.Store:
					if y.Addr == cell {
						e.resolveElements(r, y.Val, depth+1)
					}
				case *ssa.UnOp:
					e.resolveStoredInto(r, y, depth)
				}
			}
		case *ssa.Global:
			for _, val := range e.globalStores(cell) {
				e.resolveElements(r, val, depth+1)
			}
			for _, val := range e.globalElements(cell) {
				e.resolveValue(r, val, depth+1)
			}
		case *ssa.FreeVar:
			if binding := bindingOf(cell); binding != nil {
				if alloc, ok := binding.(*ssa.Alloc); ok {
					for _, ref := range referrers(alloc) {
						if store, ok := ref.(*ssa.Store); ok && store.Addr == alloc {
							e.resolveElements(r, store.Val, depth+1)
						}
					}
				}
			}
		}
	}
}

// resolveStoredInto follows the elements written through the value c itself.
func (e *Engine) resolveStoredInto(r *funcResolver, c ssa.Value, depth int) {
	for _, val := range elementsWritten(c) {
		e.resolveValue(r, val, depth+1)
	}
}

func elementsWritten(c ssa.Value) []ssa.Value {
	var out []ssa.Value
	for _, ref := range referrers(c) {
		switch x := ref.(type) {
		case *ssa.IndexAddr:
			if x.X != c {
				continue
			}
			for _, use := range referrers(x) {
				if store, ok := use.(*ssa.Store); ok && store.Addr == x {
					out = append(out, store.Val)
				}
			}
		case *ssa.MapUpdate:
			if x.Map == c {
				out = append(out, x.Value)
			}
		case *ssa.Send:
			if x.Chan == c {
				out = append(out, x.X)
			}
		case *ssa.Select:
			for _, state := range x.States {
				if state.Chan == c && state.Send != nil {
					out = append(out, state.Send)
				}
			}
		}
	}
	return out
}

func referrers(v ssa.Value) []ssa.Instruction {
	if refs := v.Referrers(); refs != nil {
		return *refs
	}
	return nil
}

// bindingOf returns the value the enclosing function binds to a free variable.
func bindingOf(fv *ssa.FreeVar) ssa.Value {
	fn := fv.Parent()
	if fn == nil || fn.Parent() == nil {
		return nil
	}
	index := -1
	for i, candidate := range fn.FreeVars {
		if candidate == fv {
			index = i
		}
	}
	for _, block := range fn.Parent().Blocks {
		for _, instr := range block.Instrs {
			if mc, ok := instr.(*ssa.MakeClosure); ok && mc.Fn == fn && index >= 0 && index < len(mc.Bindings) {
				return mc.Bindings[index]
			}
		}
	}
	return nil
}

// globalIndex records what the program stores into package-level variables.
type globalIndex struct {
	stores   map[*ssa.Global][]ssa.Value
	elements map[*ssa.Global][]ssa.Value
}

func (e *Engine) indexGlobals(funcs []*ssa.Function) {
	idx := &globalIndex{stores: map[*ssa.Global][]ssa.Value{}, elements: map[*ssa.Global][]ssa.Value{}}
	for _, fn := range funcs {
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				switch x := instr.(type) {
				case *ssa.Store:
					if g, ok := x.Addr.(*ssa.Global); ok {
						idx.stores[g] = append(idx.stores[g], x.Val)
					}
				case *ssa.UnOp:
					if g, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
						idx.elements[g] = append(idx.elements[g], elementsWritten(x)...)
					}
				}
			}
		}
	}
	e.globals = idx
}

func (e *Engine) globalStores(g *ssa.Global) []ssa.Value {
	if e.globals == nil {
		return nil
	}
	return e.globals.stores[g]
}

func (e *Engine) globalElements(g *ssa.Global) []ssa.Value {
	if e.globals == nil {
		return nil
	}
	return e.globals.elements[g]
}

// isDynamicCall reports whether a call goes through a function value.
func isDynamicCall(common *ssa.CallCommon) bool {
	if common == nil || common.IsInvoke() || common.StaticCallee() != nil {
		return false
	}
	_, builtin := common.Value.(*ssa.Builtin)
	return !builtin
}

// isMapsCall reports whether a call is into the standard maps package.
func isMapsCall(common *ssa.CallCommon) bool {
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	if origin := callee.Origin(); origin != nil {
		callee = origin
	}
	return callee.Pkg != nil && callee.Pkg.Pkg != nil && callee.Pkg.Pkg.Path() == "maps"
}

// isIteratorShape reports whether t is the type of an iter.Seq or iter.Seq2.
func isIteratorShape(t types.Type) bool {
	sig, ok := t.Underlying().(*types.Signature)
	if !ok || sig.Params().Len() != 1 || sig.Results().Len() != 0 {
		return false
	}
	yield, ok := sig.Params().At(0).Type().Underlying().(*types.Signature)
	if !ok || yield.Results().Len() != 1 || yield.Params().Len() > 2 {
		return false
	}
	basic, ok := yield.Results().At(0).Type().Underlying().(*types.Basic)
	return ok && basic.Kind() == types.Bool
}

// functionValueUses calls visit for every function a body creates a
// value of, passes as an argument, or calls through a function value.
func (e *Engine) functionValueUses(fn *ssa.Function, visit func(*ssa.Function)) {
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			if mc, ok := instr.(*ssa.MakeClosure); ok {
				if closure, ok := mc.Fn.(*ssa.Function); ok {
					visit(closure)
				}
			}
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			common := call.Common()
			if isDynamicCall(common) {
				for _, t := range e.funcTargets(common.Value) {
					visit(t.fn)
				}
			}
			for _, arg := range common.Args {
				if _, ok := arg.Type().Underlying().(*types.Signature); ok {
					for _, t := range e.funcTargets(arg) {
						visit(t.fn)
					}
				}
			}
		}
	}
}

// withValueTargets adds the functions that are only reached as values, with
// what they statically call, so that they are summarised.
func (e *Engine) withValueTargets(funcs []*ssa.Function) []*ssa.Function {
	present := make(map[*ssa.Function]bool, len(funcs))
	for _, fn := range funcs {
		present[fn] = true
	}
	original := len(funcs)
	add := func(fn *ssa.Function) {
		if fn != nil && len(fn.Blocks) > 0 && !present[fn] {
			present[fn] = true
			funcs = append(funcs, fn)
		}
	}
	for i := 0; i < len(funcs); i++ {
		fn := funcs[i]
		// Only code whose findings can be reported is followed further.
		if !e.inValueScope(fn) {
			continue
		}
		e.functionValueUses(fn, add)
		if i >= original {
			for _, callee := range staticCalleesOf(fn) {
				add(callee)
			}
		}
	}
	if len(funcs) > original {
		sortFunctions(funcs)
	}
	return funcs
}

// inputIndex returns which input of the current function a value is, or -1.
// When cell is true, v is the address of the variable holding the value.
func (s *intra) inputIndex(v ssa.Value, cell bool) int {
	switch x := v.(type) {
	case *ssa.Parameter:
		for i, p := range s.fn.Params {
			if p == x && !cell {
				return i
			}
		}
	case *ssa.FreeVar:
		for i, f := range s.fn.FreeVars {
			if f == x {
				return len(s.fn.Params) + i
			}
		}
	case *ssa.Alloc:
		if !cell {
			return -1
		}
		for _, ref := range referrers(x) {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == x {
				if idx := s.inputIndex(store.Val, false); idx >= 0 {
					return idx
				}
			}
		}
	case *ssa.ChangeType:
		if !cell {
			return s.inputIndex(x.X, false)
		}
	case *ssa.UnOp:
		if x.Op == token.MUL && !cell {
			return s.inputIndex(x.X, true)
		}
	}
	return -1
}

// calleeValue is a function value a call is about to run: either the value
// itself, or the address of the variable that holds it.
type calleeValue struct {
	v    ssa.Value
	cell bool
}

// inputs tells the effects of a callee what its inputs are at one call: the
// taint each carries, and the SSA value behind it when the caller has one.
type inputs struct {
	labels func(index int) LabelSet
	value  func(index int) (calleeValue, bool)
}

// inputsFor builds the inputs of target when it is run as the value `run`.
// args describes the parameters.
func (s *intra) inputsFor(state taintState, t funcTarget, run calleeValue, args inputs) inputs {
	nParams := len(t.fn.Params)
	local := t.closure != nil && t.closure.Parent() == s.fn
	return inputs{
		labels: func(i int) LabelSet {
			if i < nParams {
				return args.labels(i)
			}
			if local {
				if j := i - nParams; j < len(t.closure.Bindings) {
					return s.taintOf(state, t.closure.Bindings[j])
				}
				return LabelSet{}
			}
			// The closure was built elsewhere, so what it captured is what
			// the function value itself carries.
			if run.v == nil {
				return LabelSet{}
			}
			return s.taintOf(state, run.v)
		},
		value: func(i int) (calleeValue, bool) {
			if i < nParams {
				return args.value(i)
			}
			if j := i - nParams; local && j < len(t.closure.Bindings) {
				b := t.closure.Bindings[j]
				_, isPointer := b.Type().Underlying().(*types.Pointer)
				return calleeValue{v: b, cell: isPointer}, true
			}
			return calleeValue{}, false
		},
	}
}

// invoke applies the effects of running the function value `run` with the
// given argument taint. When nothing names the function and it is an input of
// the current function, the call is recorded for this function's summary.
func (s *intra) invoke(state taintState, run calleeValue, args []LabelSet, common *ssa.CallCommon, pos token.Pos, depth int) {
	if depth > maxInvokeDepth || run.v == nil {
		return
	}
	var targets []funcTarget
	if run.cell {
		targets = s.engine.funcTargetsAt(run.v)
	} else {
		targets = s.engine.funcTargets(run.v)
	}
	if len(targets) == 0 {
		idx := s.inputIndex(run.v, run.cell)
		if idx < 0 {
			return
		}
		recorded := s.invokes[idx]
		for i, labels := range args {
			if i == len(recorded) {
				recorded = append(recorded, LabelSet{})
			}
			recorded[i] = recorded[i].Merge(labels)
		}
		s.invokes[idx] = recorded
		return
	}
	argInputs := inputs{
		labels: func(i int) LabelSet {
			if i < len(args) {
				return args[i]
			}
			return LabelSet{}
		},
		value: func(int) (calleeValue, bool) { return calleeValue{}, false },
	}
	for _, t := range targets {
		in := s.inputsFor(state, t, run, argInputs)
		summary := s.engine.summaryFor(t.fn)
		if summary == nil {
			continue
		}
		if s.collectSinks {
			s.summarySinks(summary, t.fn, common, pos, func(i int, _ []string) LabelSet { return in.labels(i) })
		}
		s.applyEffects(state, summary, t.fn, in, common, pos, depth+1)
	}
}

// applyEffects replays a callee's writes to captured variables and the calls
// it makes to the functions it was handed.
func (s *intra) applyEffects(state taintState, summary *FuncSummary, callee *ssa.Function, in inputs, common *ssa.CallCommon, pos token.Pos, depth int) {
	if len(summary.FreeWrites) == 0 && len(summary.Invokes) == 0 {
		return
	}
	if s.applying[callee] {
		return
	}
	s.applying[callee] = true
	defer delete(s.applying, callee)

	keys := make([]freeWriteKey, 0, len(summary.FreeWrites))
	for key := range summary.FreeWrites {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.input != b.input {
			return a.input < b.input
		}
		if a.suffix != b.suffix {
			return a.suffix < b.suffix
		}
		return !a.channel && b.channel
	})
	for _, key := range keys {
		target, ok := in.value(key.input)
		if !ok || !target.cell {
			continue
		}
		labels := s.instantiate(callee, summary.FreeWrites[key], in, common, pos)
		if labels.IsEmpty() {
			continue
		}
		location := s.pathKey(target.v) + key.suffix
		if key.channel {
			location = "chan:" + location
		}
		state.memory[location] = state.memory[location].Merge(labels)
	}

	targets := make([]int, 0, len(summary.Invokes))
	for idx := range summary.Invokes {
		targets = append(targets, idx)
	}
	sort.Ints(targets)
	for _, idx := range targets {
		run, ok := in.value(idx)
		if !ok {
			continue
		}
		templates := summary.Invokes[idx]
		args := make([]LabelSet, len(templates))
		for i, template := range templates {
			args[i] = s.instantiate(callee, template, in, common, pos)
		}
		s.invoke(state, run, args, common, pos, depth)
	}
}

// instantiate rewrites labels recorded in a callee's summary into the caller's:
// a label of a callee input becomes what the caller supplied for it, and a
// label naming a real source is kept.
func (s *intra) instantiate(callee *ssa.Function, template LabelSet, in inputs, common *ssa.CallCommon, pos token.Pos) LabelSet {
	if template.IsEmpty() {
		return LabelSet{}
	}
	ids := make(map[string]int, len(callee.Params)+len(callee.FreeVars))
	for i := 0; i < len(callee.Params)+len(callee.FreeVars); i++ {
		ids[paramLabel(callee, i).ID] = i
	}
	var out, sources LabelSet
	for _, label := range template.Labels() {
		if idx, ok := ids[label.ID]; ok {
			supplied := in.labels(idx).AddSanitizedCategories(label.SanitizedCategories...)
			out = out.Merge(supplied)
		} else if label.Provenance != "parameter" && label.SourceNode != nil {
			sources = sources.Add(label)
		}
	}
	// A source read from a tainted input, such as r.FormValue, describes the
	// same data the input already carries, so it is used only when the input
	// brought nothing.
	if out.IsEmpty() {
		out = sources
	}
	return withStep(out, s.step("call", "call", callDisplayName(common), callSymbolOf(common), "", "", pos))
}

// applyFunctionValueCall handles what a call does beyond its result: the
// callbacks its callees run and the captured variables they write.
func (s *intra) applyFunctionValueCall(state taintState, common *ssa.CallCommon, targets []funcTarget, pos token.Pos) {
	if common.IsInvoke() || len(s.engine.sinkModelsFor(common)) > 0 {
		return
	}
	args := inputs{
		labels: func(i int) LabelSet {
			if i >= len(common.Args) {
				return LabelSet{}
			}
			return s.taintOf(state, common.Args[i]).Merge(s.variadicElementTaint(state, common.Args[i]))
		},
		value: func(i int) (calleeValue, bool) {
			if i >= len(common.Args) {
				return calleeValue{}, false
			}
			return calleeValue{v: common.Args[i]}, true
		},
	}

	if callee := s.engine.throughLinkname(common.StaticCallee()); callee != nil {
		mc, _ := common.Value.(*ssa.MakeClosure)
		if summary := s.engine.summaryFor(callee); summary != nil {
			t := funcTarget{fn: callee, closure: mc}
			s.applyEffects(state, summary, callee, s.inputsFor(state, t, calleeValue{}, args), common, pos, 0)
		}
		return
	}
	if !isDynamicCall(common) {
		return
	}
	if len(targets) == 0 {
		for _, fn := range s.engine.fieldFuncCandidates(common) {
			targets = append(targets, funcTarget{fn: fn})
		}
	}
	if len(targets) > 0 {
		for _, t := range targets {
			if summary := s.engine.summaryFor(t.fn); summary != nil {
				s.applyEffects(state, summary, t.fn, s.inputsFor(state, t, calleeValue{v: common.Value}, args), common, pos, 0)
			}
		}
		return
	}
	switch {
	case s.inputIndex(common.Value, false) >= 0 && !isIteratorShape(common.Value.Type()):
		values := make([]LabelSet, len(common.Args))
		for i := range common.Args {
			values[i] = args.labels(i)
		}
		s.invoke(state, calleeValue{v: common.Value}, values, common, pos, 0)
	case isIteratorShape(common.Value.Type()) && len(common.Args) == 1:
		// An iterator nothing names, such as one a caller supplied or one a
		// library built, yields what it carries.
		carried := s.taintOf(state, common.Value)
		s.invoke(state, calleeValue{v: common.Args[0]}, []LabelSet{carried, carried}, common, pos, 0)
	}
}

// fromModelledCall reports whether a function value is a result of a
// standard-library call the model database says passes its input through, such
// as the next function iter.Pull returns. Calling it yields what it carries.
func (s *intra) fromModelledCall(v ssa.Value) bool {
	ex, ok := v.(*ssa.Extract)
	if !ok {
		return false
	}
	call, ok := ex.Tuple.(*ssa.Call)
	if !ok {
		return false
	}
	for _, entry := range s.engine.modelsForCall(call.Common()) {
		if entry.Kind == "passthrough" {
			return true
		}
	}
	return false
}

// packageOf names the package a function comes from, following closures to
// their parent and instantiations and method wrappers to what they were made
// from.
func packageOf(fn *ssa.Function) string {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	switch {
	case fn.Pkg != nil && fn.Pkg.Pkg != nil:
		return fn.Pkg.Pkg.Path()
	case fn.Object() != nil && fn.Object().Pkg() != nil:
		return fn.Object().Pkg().Path()
	}
	return ""
}

// isStandardFunction reports whether fn belongs to the standard library.
func (e *Engine) isStandardFunction(fn *ssa.Function) bool {
	path := packageOf(fn)
	return path != "" && e.isStandardPackage(path)
}

// inValueScope reports whether the functions fn uses as values are collected:
// always for the main module, and for dependencies under a wider scope. The
// standard library is never expanded past what local code reaches.
func (e *Engine) inValueScope(fn *ssa.Function) bool {
	path := packageOf(fn)
	if path == "" || e.isStandardPackage(path) {
		return false
	}
	mod := e.moduleForPackagePath(path)
	return e.scope == "all" || e.scope == "dependencies" || mod == nil || mod.Main
}

// paramLabel is the label standing for input i of fn during its summary.
func paramLabel(fn *ssa.Function, i int) TaintLabel {
	sourceID := fn.String() + "-param-" + strconv.Itoa(i)
	return TaintLabel{ID: NewParamLabelID(sourceID, i), SourceID: sourceID, Provenance: "parameter"}
}

// capturedWrites reads what the converged state holds behind each captured
// variable, which is what the function wrote there.
func (s *intra) capturedWrites() map[freeWriteKey]LabelSet {
	out := map[freeWriteKey]LabelSet{}
	for i, fv := range s.fn.FreeVars {
		if _, ok := fv.Type().Underlying().(*types.Pointer); !ok {
			continue
		}
		base := s.pathKey(fv)
		for _, state := range s.out {
			// Sorted, so that the order of merged labels does not depend on
			// map iteration.
			keys := make([]string, 0, len(state.memory))
			for key := range state.memory {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				labels := state.memory[key]
				channel := strings.HasPrefix(key, "chan:")
				suffix, ok := strings.CutPrefix(strings.TrimPrefix(key, "chan:"), base)
				if !ok || (suffix != "" && suffix[0] != '.' && suffix[0] != '[') {
					continue
				}
				k := freeWriteKey{input: len(s.fn.Params) + i, suffix: suffix, channel: channel}
				out[k] = out[k].Merge(labels)
			}
		}
	}
	return out
}
