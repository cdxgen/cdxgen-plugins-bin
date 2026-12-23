package analyzer

import (
	"go/constant"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// This file proves, on the SSA form, which values a crypto call receives:
// the RSA modulus length, the elliptic curve, the ML-DSA parameter set, the
// kind of key that signs and whether a certificate template is a CA. Every
// rule follows the value to all its sources. One source that cannot be
// followed makes the whole answer unknown, so a value is reported only when
// every way of reaching the call gives it; several proven values are all
// reported. Nothing is guessed from a name.

// maxValueDepth bounds how far a value is followed through calls, fields
// and variables.
const maxValueDepth = 12

// valueLeaf answers for the values it understands. handled is false when the
// generic rules of the resolver apply.
type valueLeaf func(r *valueResolver, v ssa.Value, env valueEnv, depth int, seen map[ssa.Value]bool) (values []string, ok, handled bool)

// valueEnv binds the parameters of a function being followed into to the
// arguments of the call that entered it.
type valueEnv struct {
	params map[*ssa.Parameter]ssa.Value
	outer  *valueEnv
}

type fieldKey struct {
	named *types.Named
	index int
}

// valueResolver indexes the functions of the analysed modules once, on the
// first question asked.
type valueResolver struct {
	a         *Analyzer
	ctx       *ssaContext
	indexed   bool
	functions []*ssa.Function
	calls     map[token.Pos]ssa.CallInstruction
	callers   map[*ssa.Function][]ssa.CallInstruction
	// escaped functions are used as values, so their callers are not all
	// known.
	escaped      map[*ssa.Function]bool
	globalStores map[*ssa.Global][]*ssa.Store
	globalLeaks  map[*ssa.Global]bool
	fieldStores  map[fieldKey][]ssa.Value
	fieldLeaks   map[fieldKey]bool
}

func newValueResolver(a *Analyzer, ctx *ssaContext) *valueResolver {
	return &valueResolver{a: a, ctx: ctx}
}

// localPackage reports whether the package belongs to an analysed module.
func (r *valueResolver) localPackage(pkg *types.Package) bool {
	if pkg == nil {
		return false
	}
	p := r.a.packageByPath[pkg.Path()]
	return p != nil && p.Module != nil && p.Module.Main
}

func (r *valueResolver) index() {
	if r.indexed {
		return
	}
	r.indexed = true
	r.calls = map[token.Pos]ssa.CallInstruction{}
	r.callers = map[*ssa.Function][]ssa.CallInstruction{}
	r.escaped = map[*ssa.Function]bool{}
	r.globalStores = map[*ssa.Global][]*ssa.Store{}
	r.globalLeaks = map[*ssa.Global]bool{}
	r.fieldStores = map[fieldKey][]ssa.Value{}
	r.fieldLeaks = map[fieldKey]bool{}
	if r.ctx == nil {
		return
	}
	for _, fn := range r.ctx.functions {
		if fn.Pkg == nil && fn.Origin() == nil {
			continue
		}
		owner := fn.Pkg
		if owner == nil {
			owner = fn.Origin().Pkg
		}
		if owner == nil || !r.localPackage(owner.Pkg) {
			continue
		}
		r.functions = append(r.functions, fn)
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				r.indexInstruction(instr)
			}
		}
	}
}

func (r *valueResolver) indexInstruction(instr ssa.Instruction) {
	var callee ssa.Value
	if call, ok := instr.(ssa.CallInstruction); ok {
		common := call.Common()
		if common.Pos().IsValid() {
			r.calls[common.Pos()] = call
		}
		if static := common.StaticCallee(); static != nil && !common.IsInvoke() {
			r.callers[static] = append(r.callers[static], call)
			callee = common.Value
		}
	}
	// Debug references name the source identifier; they use nothing.
	if _, debug := instr.(*ssa.DebugRef); debug {
		return
	}
	for _, operand := range instr.Operands(nil) {
		if operand == nil || *operand == nil {
			continue
		}
		switch value := (*operand).(type) {
		case *ssa.Function:
			if ssa.Value(value) != callee {
				r.escaped[value] = true
			}
		case *ssa.Global:
			switch x := instr.(type) {
			case *ssa.Store:
				if x.Addr == ssa.Value(value) {
					r.globalStores[value] = append(r.globalStores[value], x)
					continue
				}
				r.globalLeaks[value] = true
			case *ssa.UnOp, *ssa.DebugRef:
			default:
				r.globalLeaks[value] = true
			}
		}
	}
	if address, ok := instr.(*ssa.FieldAddr); ok {
		key, ok := fieldKeyOf(address.X.Type(), address.Field)
		if !ok {
			return
		}
		for _, ref := range referrers(address) {
			switch x := ref.(type) {
			case *ssa.Store:
				if x.Addr == ssa.Value(address) {
					r.fieldStores[key] = append(r.fieldStores[key], x.Val)
					continue
				}
				r.fieldLeaks[key] = true
			case *ssa.UnOp, *ssa.DebugRef:
			default:
				r.fieldLeaks[key] = true
			}
		}
	}
}

func referrers(v ssa.Value) []ssa.Instruction {
	if refs := v.Referrers(); refs != nil {
		return *refs
	}
	return nil
}

func fieldKeyOf(typ types.Type, index int) (fieldKey, bool) {
	typ = types.Unalias(typ)
	if pointer, ok := typ.Underlying().(*types.Pointer); ok {
		typ = types.Unalias(pointer.Elem())
	}
	named, ok := typ.(*types.Named)
	if !ok {
		return fieldKey{}, false
	}
	return fieldKey{named: named.Origin(), index: index}, true
}

// callAt returns the SSA call of the source call whose "(" is at pos.
func (r *valueResolver) callAt(pos token.Pos) ssa.CallInstruction {
	if r == nil {
		return nil
	}
	r.index()
	return r.calls[pos]
}

// resolve returns every value v can hold, sorted, or ok=false when some
// source of it is unknown.
func (r *valueResolver) resolve(v ssa.Value, leaf valueLeaf) ([]string, bool) {
	r.index()
	values, ok := r.follow(v, leaf, valueEnv{}, 0, map[ssa.Value]bool{})
	if !ok || len(values) == 0 {
		return nil, false
	}
	return uniqueSorted(values), true
}

func uniqueSorted(values []string) []string {
	sort.Strings(values)
	out := values[:0]
	for i, value := range values {
		if i == 0 || value != values[i-1] {
			out = append(out, value)
		}
	}
	return out
}

func (r *valueResolver) followAll(values []ssa.Value, leaf valueLeaf, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool) {
	var out []string
	if len(values) == 0 {
		return nil, false
	}
	for _, v := range values {
		got, ok := r.follow(v, leaf, env, depth+1, seen)
		if !ok {
			return nil, false
		}
		out = append(out, got...)
	}
	return out, true
}

func (r *valueResolver) follow(v ssa.Value, leaf valueLeaf, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool) {
	if v == nil || depth > maxValueDepth {
		return nil, false
	}
	// A value already on the path contributes nothing of its own: the other
	// edges of a loop's phi state what enters it.
	if seen[v] {
		return nil, true
	}
	seen[v] = true
	defer delete(seen, v)
	if values, ok, handled := leaf(r, v, env, depth, seen); handled {
		return values, ok
	}
	switch x := v.(type) {
	case *ssa.Phi:
		return r.followAll(x.Edges, leaf, env, depth, seen)
	case *ssa.MakeInterface:
		return r.follow(x.X, leaf, env, depth+1, seen)
	case *ssa.ChangeInterface:
		return r.follow(x.X, leaf, env, depth+1, seen)
	case *ssa.ChangeType:
		return r.follow(x.X, leaf, env, depth+1, seen)
	case *ssa.Convert:
		return r.follow(x.X, leaf, env, depth+1, seen)
	case *ssa.TypeAssert:
		if x.CommaOk {
			return nil, false
		}
		return r.follow(x.X, leaf, env, depth+1, seen)
	case *ssa.Parameter:
		return r.parameter(x, leaf, env, depth, seen)
	case *ssa.Call:
		return r.results(x, 0, leaf, env, depth, seen)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return r.results(call, x.Index, leaf, env, depth, seen)
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return r.load(x.X, leaf, env, depth, seen)
		}
	case *ssa.Field:
		if key, ok := fieldKeyOf(x.X.Type(), x.Field); ok {
			return r.fieldValues(key, leaf, depth, seen)
		}
	}
	return nil, false
}

// parameter follows a parameter to the argument of the call that entered
// the function, or to the arguments of all its calls when those are all
// known: a function nothing outside the module can call and that is never
// used as a value.
func (r *valueResolver) parameter(p *ssa.Parameter, leaf valueLeaf, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool) {
	if arg, ok := env.params[p]; ok {
		outer := valueEnv{}
		if env.outer != nil {
			outer = *env.outer
		}
		return r.follow(arg, leaf, outer, depth+1, seen)
	}
	fn := p.Parent()
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() != nil || r.escaped[fn] || fn.Pkg == nil {
		return nil, false
	}
	if token.IsExported(fn.Name()) && fn.Pkg.Pkg.Name() != "main" {
		return nil, false
	}
	index := parameterIndex(fn.Params, p)
	var args []ssa.Value
	for _, call := range r.callers[fn] {
		common := call.Common()
		if index >= len(common.Args) {
			return nil, false
		}
		args = append(args, common.Args[index])
	}
	return r.followAll(args, leaf, valueEnv{}, depth, seen)
}

// results follows result index of a call of a function of the analysed
// modules through all its return statements.
func (r *valueResolver) results(call *ssa.Call, index int, leaf valueLeaf, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool) {
	common := call.Common()
	callee := common.StaticCallee()
	if common.IsInvoke() || callee == nil || callee.Blocks == nil || callee.Pkg == nil || !r.localPackage(callee.Pkg.Pkg) {
		return nil, false
	}
	inner := valueEnv{params: map[*ssa.Parameter]ssa.Value{}, outer: &env}
	for i, param := range callee.Params {
		if i < len(common.Args) {
			inner.params[param] = common.Args[i]
		}
	}
	var out []string
	returns := 0
	for _, block := range callee.Blocks {
		ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || index >= len(ret.Results) {
			continue
		}
		// An error path returning nil gives the caller no key to use.
		if constant, ok := ret.Results[index].(*ssa.Const); ok && constant.IsNil() {
			continue
		}
		values, ok := r.follow(ret.Results[index], leaf, inner, depth+1, seen)
		if !ok {
			return nil, false
		}
		returns++
		out = append(out, values...)
	}
	return out, returns > 0
}

// load follows a read through an address.
func (r *valueResolver) load(address ssa.Value, leaf valueLeaf, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool) {
	switch x := address.(type) {
	case *ssa.Global:
		// Only a variable no other module can write and whose every store is
		// in the package initializer has a proven value.
		if x.Pkg == nil || !r.localPackage(x.Pkg.Pkg) || r.globalLeaks[x] || (token.IsExported(x.Name()) && x.Pkg.Pkg.Name() != "main") {
			return nil, false
		}
		var values []ssa.Value
		for _, store := range r.globalStores[x] {
			if !isPackageInitializer(store.Parent()) || store.Parent().Name() != "init" {
				return nil, false
			}
			values = append(values, store.Val)
		}
		return r.followAll(values, leaf, valueEnv{}, depth, seen)
	case *ssa.Alloc:
		values, ok := cellValues(x, map[ssa.Value]bool{})
		if !ok {
			return nil, false
		}
		return r.followAll(values, leaf, env, depth, seen)
	case *ssa.FreeVar:
		binding, ok := closureBinding(x)
		if !ok {
			return nil, false
		}
		return r.load(binding, leaf, valueEnv{}, depth+1, seen)
	case *ssa.FieldAddr:
		// A struct this function holds and hands to nobody is read from its
		// own stores; any other one from every store of the field.
		if alloc, ok := x.X.(*ssa.Alloc); ok {
			if values, ok := localFieldValues(alloc, x.Field); ok {
				return r.followAll(values, leaf, env, depth, seen)
			}
		}
		if key, ok := fieldKeyOf(x.X.Type(), x.Field); ok {
			return r.fieldValues(key, leaf, depth, seen)
		}
	}
	return nil, false
}

// fieldValues answers for a struct field of any instance: an unexported
// field of a type of the analysed modules, never address-taken, whose
// stores all give the same single value.
func (r *valueResolver) fieldValues(key fieldKey, leaf valueLeaf, depth int, seen map[ssa.Value]bool) ([]string, bool) {
	strct, ok := key.named.Underlying().(*types.Struct)
	if !ok || key.index >= strct.NumFields() || strct.Field(key.index).Exported() || !r.localPackage(key.named.Obj().Pkg()) || r.fieldLeaks[key] {
		return nil, false
	}
	values, ok := r.followAll(r.fieldStores[key], leaf, valueEnv{}, depth, seen)
	if !ok || len(uniqueSorted(values)) != 1 {
		return nil, false
	}
	return uniqueSorted(values), true
}

// cellValues returns what is stored into a variable that lives in memory,
// because a closure captures it, when nothing else can write it.
func cellValues(cell ssa.Value, seen map[ssa.Value]bool) ([]ssa.Value, bool) {
	if seen[cell] {
		return nil, true
	}
	seen[cell] = true
	var values []ssa.Value
	for _, ref := range referrers(cell) {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != cell {
				return nil, false
			}
			values = append(values, x.Val)
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.MakeClosure:
			fn, ok := x.Fn.(*ssa.Function)
			if !ok {
				return nil, false
			}
			for i, binding := range x.Bindings {
				if binding != cell {
					continue
				}
				inner, ok := cellValues(fn.FreeVars[i], seen)
				if !ok {
					return nil, false
				}
				values = append(values, inner...)
			}
		default:
			return nil, false
		}
	}
	return values, true
}

// closureBinding returns the variable a captured name refers to, when the
// closure is made in one place.
func closureBinding(free *ssa.FreeVar) (ssa.Value, bool) {
	fn := free.Parent()
	parent := fn.Parent()
	if parent == nil {
		return nil, false
	}
	index := -1
	for i, candidate := range fn.FreeVars {
		if candidate == free {
			index = i
		}
	}
	var binding ssa.Value
	for _, block := range parent.Blocks {
		for _, instr := range block.Instrs {
			closure, ok := instr.(*ssa.MakeClosure)
			if !ok || closure.Fn != ssa.Value(fn) || index < 0 || index >= len(closure.Bindings) {
				continue
			}
			if binding != nil && binding != closure.Bindings[index] {
				return nil, false
			}
			binding = closure.Bindings[index]
		}
	}
	return binding, binding != nil
}

// localFieldValues returns the stores to one field of a struct that only
// this function sees: its address is not handed out. A literal assigned to
// a variable is built in a cell of its own and copied, so the copy is
// followed to that cell.
func localFieldValues(alloc *ssa.Alloc, field int) ([]ssa.Value, bool) {
	var values []ssa.Value
	for _, ref := range referrers(alloc) {
		switch x := ref.(type) {
		case *ssa.FieldAddr:
			for _, inner := range referrers(x) {
				switch use := inner.(type) {
				case *ssa.Store:
					if use.Addr != ssa.Value(x) {
						return nil, false
					}
					if x.Field == field {
						values = append(values, use.Val)
					}
				case *ssa.UnOp, *ssa.DebugRef:
				default:
					return nil, false
				}
			}
		case *ssa.Store:
			source, ok := copiedCell(x, alloc)
			if !ok {
				return nil, false
			}
			if source != nil {
				copied, ok := localFieldValues(source, field)
				if !ok {
					return nil, false
				}
				values = append(values, copied...)
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return nil, false
		}
	}
	return values, len(values) > 0
}

// copiedCell explains a store of a whole struct into cell: the zero value
// (no source) or the value of another local cell.
func copiedCell(store *ssa.Store, cell ssa.Value) (*ssa.Alloc, bool) {
	if store.Addr != cell {
		return nil, false
	}
	switch value := store.Val.(type) {
	case *ssa.Const:
		return nil, value.Value == nil
	case *ssa.UnOp:
		source, ok := value.X.(*ssa.Alloc)
		return source, ok && value.Op == token.MUL && ssa.Value(source) != cell
	}
	return nil, false
}

// calleeSymbol names the function or interface method a call invokes, the
// way the catalog names symbols: package path, dot, name.
func calleeSymbol(common *ssa.CallCommon) string {
	var object types.Object
	if common.IsInvoke() {
		object = common.Method
	} else if callee := common.StaticCallee(); callee != nil {
		object = callee.Object()
	}
	if object == nil || object.Pkg() == nil {
		return ""
	}
	return object.Pkg().Path() + "." + object.Name()
}

// sizeLeaf reads a key size. Zero and negative values generate no key, so
// a path that carries one leaves the size unknown.
func sizeLeaf(r *valueResolver, v ssa.Value, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool, bool) {
	c, ok := v.(*ssa.Const)
	if !ok {
		return nil, false, false
	}
	if c.Value == nil || c.Value.Kind() != constant.Int || constant.Sign(c.Value) <= 0 {
		return nil, false, true
	}
	return []string{c.Value.ExactString()}, true, true
}

func constantLeaf(r *valueResolver, v ssa.Value, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool, bool) {
	c, ok := v.(*ssa.Const)
	if !ok {
		return nil, false, false
	}
	if c.Value == nil || (c.Value.Kind() != constant.Int && c.Value.Kind() != constant.Bool) {
		return nil, false, true
	}
	return []string{c.Value.ExactString()}, true, true
}

// curveNames are the curve constructors of crypto/elliptic and crypto/ecdh.
var curveNames = map[string]string{
	"crypto/elliptic.P224": "P-224",
	"crypto/elliptic.P256": "P-256",
	"crypto/elliptic.P384": "P-384",
	"crypto/elliptic.P521": "P-521",
	"crypto/ecdh.P256":     "P-256",
	"crypto/ecdh.P384":     "P-384",
	"crypto/ecdh.P521":     "P-521",
	"crypto/ecdh.X25519":   "X25519",
}

// symbolLeaf answers for a call of one of the named constructors.
func symbolLeaf(names map[string]string) valueLeaf {
	return func(r *valueResolver, v ssa.Value, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool, bool) {
		call, ok := v.(*ssa.Call)
		if !ok {
			return nil, false, false
		}
		name, ok := names[calleeSymbol(call.Common())]
		if !ok {
			return nil, false, false
		}
		return []string{name}, true, true
	}
}

var mldsaSetNames = func() map[string]string {
	names := map[string]string{}
	for symbol, class := range mldsaParameterSets {
		names[symbol] = class.name
	}
	return names
}()

// A key is described as "family|parameter": the RSA modulus length, the
// curve of an EC key or the ML-DSA parameter set. The parameter is empty
// when the family is certain and the parameter is not.
const keySeparator = "|"

// keyFamilyOfType names the family of a standard private key type.
func keyFamilyOfType(typ types.Type) string {
	path, ok := namedTypePath(typ)
	if !ok {
		return ""
	}
	switch path {
	case "crypto/rsa.PrivateKey":
		return "rsa"
	case "crypto/ecdsa.PrivateKey":
		return "ecdsa"
	case "crypto/ed25519.PrivateKey":
		return "ed25519"
	case "crypto/ecdh.PrivateKey":
		return "ecdh"
	case "crypto/mldsa.PrivateKey":
		return "mldsa"
	}
	return ""
}

func describeKeys(family string, params []string, ok bool) []string {
	if !ok || len(params) == 0 {
		return []string{family + keySeparator}
	}
	out := make([]string, 0, len(params))
	for _, param := range params {
		out = append(out, family+keySeparator+param)
	}
	return out
}

// keyLeaf follows a key to the call that generated it. A value of a known
// private key type whose origin cannot be followed keeps its family.
func keyLeaf(r *valueResolver, v ssa.Value, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool, bool) {
	var call *ssa.Call
	index := 0
	switch x := v.(type) {
	case *ssa.Call:
		call = x
	case *ssa.Extract:
		call, _ = x.Tuple.(*ssa.Call)
		index = x.Index
	case *ssa.MakeInterface:
		family := keyFamilyOfType(x.X.Type())
		if family == "" {
			return nil, false, false
		}
		values, ok := r.follow(x.X, keyLeaf, env, depth+1, seen)
		if !ok || len(values) == 0 {
			return []string{family + keySeparator}, true, true
		}
		return values, true, true
	}
	if call == nil {
		return nil, false, false
	}
	common := call.Common()
	param := func(arg ssa.Value, leaf valueLeaf) ([]string, bool) {
		values, ok := r.follow(arg, leaf, env, depth+1, seen)
		return values, ok && len(values) > 0
	}
	switch symbol := calleeSymbol(common); {
	case symbol == "crypto/rsa.GenerateKey" && index == 0 && len(common.Args) == 2:
		values, ok := param(common.Args[1], sizeLeaf)
		return describeKeys("rsa", values, ok), true, true
	case symbol == "crypto/ecdsa.GenerateKey" && index == 0 && len(common.Args) == 2:
		values, ok := param(common.Args[0], symbolLeaf(curveNames))
		return describeKeys("ecdsa", values, ok), true, true
	case symbol == "crypto/ecdh.GenerateKey" && index == 0 && common.IsInvoke():
		values, ok := param(common.Value, symbolLeaf(curveNames))
		return describeKeys("ecdh", values, ok), true, true
	case symbol == "crypto/mldsa.GenerateKey" && index == 0 && len(common.Args) == 1:
		values, ok := param(common.Args[0], symbolLeaf(mldsaSetNames))
		return describeKeys("mldsa", values, ok), true, true
	case symbol == "crypto/ed25519.GenerateKey" && index == 1:
		return []string{"ed25519" + keySeparator}, true, true
	}
	return nil, false, false
}

// templateCA states whether the certificate template at arg is a CA, when
// that is proven: the template is built where the program can see every
// write to it, and IsCA is a constant or never set.
func (r *valueResolver) templateCA(call ssa.CallInstruction, arg ssa.Value) (string, bool) {
	values, ok := r.resolve(arg, templateLeaf(call))
	if !ok || len(values) != 1 {
		return "", false
	}
	return values[0], true
}

// templateLeaf reads IsCA from an x509.Certificate literal. use is the call
// that consumes the template, which is allowed to see it.
func templateLeaf(use ssa.CallInstruction) valueLeaf {
	return func(r *valueResolver, v ssa.Value, env valueEnv, depth int, seen map[ssa.Value]bool) ([]string, bool, bool) {
		alloc, ok := v.(*ssa.Alloc)
		if !ok {
			// The value of a helper that builds the template: what the caller
			// does with it must not write it either.
			if call, ok := v.(*ssa.Call); ok && !onlyReads(call, use) {
				return nil, false, true
			}
			return nil, false, false
		}
		named, ok := namedTypePath(alloc.Type())
		if !ok || named != "crypto/x509.Certificate" {
			return nil, false, false
		}
		stores, ok := templateStores(alloc, use)
		if !ok {
			return nil, false, true
		}
		if len(stores) == 0 {
			return []string{"false"}, true, true
		}
		values, ok := r.followAll(stores, constantLeaf, env, depth, seen)
		return values, ok, true
	}
}

// templateStores returns what is stored into the IsCA field of a template
// that nothing but the certificate-creating calls can see.
func templateStores(alloc *ssa.Alloc, use ssa.CallInstruction) ([]ssa.Value, bool) {
	var stores []ssa.Value
	for _, ref := range referrers(alloc) {
		switch x := ref.(type) {
		case *ssa.FieldAddr:
			pointer, ok := x.X.Type().Underlying().(*types.Pointer)
			if !ok {
				return nil, false
			}
			strct, ok := pointer.Elem().Underlying().(*types.Struct)
			if !ok {
				return nil, false
			}
			if strct.Field(x.Field).Name() != "IsCA" {
				continue
			}
			for _, inner := range referrers(x) {
				switch value := inner.(type) {
				case *ssa.Store:
					if value.Addr != ssa.Value(x) {
						return nil, false
					}
					stores = append(stores, value.Val)
				case *ssa.UnOp, *ssa.DebugRef:
				default:
					return nil, false
				}
			}
		case ssa.CallInstruction:
			if x != use && !isCreateCertificate(x.Common()) {
				return nil, false
			}
		case *ssa.MakeInterface:
			return nil, false
		case *ssa.Store:
			source, ok := copiedCell(x, alloc)
			if !ok {
				return nil, false
			}
			if source != nil {
				copied, ok := templateStores(source, use)
				if !ok {
					return nil, false
				}
				stores = append(stores, copied...)
			}
		case *ssa.UnOp, *ssa.DebugRef, *ssa.Return:
		default:
			return nil, false
		}
	}
	return stores, true
}

func isCreateCertificate(common *ssa.CallCommon) bool {
	return strings.HasPrefix(calleeSymbol(common), "crypto/x509.CreateCertificate")
}

// onlyReads reports whether nothing done with v can change the template.
func onlyReads(v ssa.Value, use ssa.CallInstruction) bool {
	for _, ref := range referrers(v) {
		switch x := ref.(type) {
		case ssa.CallInstruction:
			if x != use && !isCreateCertificate(x.Common()) {
				return false
			}
		case *ssa.UnOp, *ssa.DebugRef, *ssa.Return:
		default:
			return false
		}
	}
	return true
}
