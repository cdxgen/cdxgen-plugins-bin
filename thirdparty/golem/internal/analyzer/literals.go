package analyzer

import (
	"go/token"
	"go/types"
	"sort"

	"golang.org/x/tools/go/ssa"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// The call graph, the static one in particular, holds no node for most
// function literals, so a function called only from a literal has no path to
// it. The calls into and out of literals are reported beside the graph, and
// each HTTP route names the functions its handler runs. The graph itself,
// which other consumers count and hash, is left as it is.

// appendLiteralCalls records the static calls of the analysed modules that a
// function literal makes or receives and that the graph does not hold.
func (a *Analyzer) appendLiteralCalls(cg *model.CallGraph, ctx *ssaContext) {
	if cg == nil || ctx == nil {
		return
	}
	nodes := map[string]bool{}
	for _, node := range cg.Nodes {
		nodes[node.ID] = true
	}
	held := map[[2]string]bool{}
	for _, edge := range cg.Edges {
		held[[2]string{edge.SourceID, edge.TargetID}] = true
	}
	added := map[string]bool{}
	addNode := func(fn *ssa.Function) string {
		node := a.callGraphNode(fn)
		if !nodes[node.ID] {
			nodes[node.ID] = true
			cg.LiteralNodes = append(cg.LiteralNodes, node)
		}
		return node.ID
	}
	for _, fn := range ctx.functions {
		if !a.analysedFunction(fn) {
			continue
		}
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				callee := call.Common().StaticCallee()
				if callee == nil || (fn.Parent() == nil && callee.Parent() == nil) || !a.analysedFunction(callee) {
					continue
				}
				source, target := addNode(fn), addNode(callee)
				pos := a.position(call.Pos())
				id := stableEdgeID(source, target, pos, "static")
				if held[[2]string{source, target}] || added[id] {
					continue
				}
				added[id] = true
				cg.LiteralEdges = append(cg.LiteralEdges, model.CallGraphEdge{
					ID: id, SourceID: source, TargetID: target, SourceName: fn.String(), TargetName: callee.String(),
					CallType: "static", Static: true, Position: pos,
				})
			}
		}
	}
	// A handler literal is a node even when it calls nothing of its own.
	for _, fn := range ctx.functions {
		if fn.Parent() != nil && a.analysedFunction(fn) && !nodes[fn.String()] {
			addNode(fn)
		}
	}
	sort.Slice(cg.LiteralNodes, func(i, j int) bool { return cg.LiteralNodes[i].ID < cg.LiteralNodes[j].ID })
	sort.Slice(cg.LiteralEdges, func(i, j int) bool { return cg.LiteralEdges[i].ID < cg.LiteralEdges[j].ID })
}

// analysedFunction reports whether fn is a declared function or literal with
// a body in one of the analysed modules.
func (a *Analyzer) analysedFunction(fn *ssa.Function) bool {
	if fn == nil || fn.Blocks == nil || fn.Synthetic != "" {
		return false
	}
	pkg := fn.Pkg
	for parent := fn; pkg == nil && parent != nil; parent = parent.Parent() {
		if origin := parent.Origin(); origin != nil {
			pkg = origin.Pkg
		} else {
			pkg = parent.Pkg
		}
	}
	if pkg == nil || pkg.Pkg == nil {
		return false
	}
	p := a.packageByPath[pkg.Pkg.Path()]
	return p != nil && p.Module != nil && p.Module.Main
}

// resolveHandlers names, for every HTTP route, the functions the registered
// handler values hold: literals, what a factory or a middleware returns,
// method values and ServeHTTP methods.
func (a *Analyzer) resolveHandlers(endpoints []model.APIEndpoint, resolver *valueResolver) {
	for i := range endpoints {
		endpoint := &endpoints[i]
		if endpoint.Kind != "http-route" {
			continue
		}
		pos, ok := a.registrations[endpoint.ID]
		if !ok {
			continue
		}
		call := resolver.callAt(pos)
		if call == nil {
			continue
		}
		h := handlerSearch{a: a, resolver: resolver, program: resolver.ctx.program, seen: map[ssa.Value]bool{}, found: map[string]bool{}}
		common := call.Common()
		args := common.Args
		if !common.IsInvoke() {
			if callee := common.StaticCallee(); callee != nil && callee.Signature.Recv() != nil && len(args) > 0 {
				args = args[1:]
			}
		}
		for _, arg := range args {
			h.follow(arg, 0)
		}
		if len(h.found) == 0 {
			continue
		}
		names := make([]string, 0, len(h.found))
		for name := range h.found {
			names = append(names, name)
		}
		sort.Strings(names)
		endpoint.HandlerFunctions = names
	}
}

type handlerSearch struct {
	a        *Analyzer
	resolver *valueResolver
	program  *ssa.Program
	seen     map[ssa.Value]bool
	found    map[string]bool
}

func (h *handlerSearch) add(fn *ssa.Function) {
	// A method value is a wrapper around the method it names.
	if fn != nil && fn.Synthetic != "" {
		if object, ok := fn.Object().(*types.Func); ok {
			fn = h.program.FuncValue(object)
		}
	}
	if h.a.analysedFunction(fn) {
		h.found[fn.String()] = true
	}
}

func (h *handlerSearch) follow(v ssa.Value, depth int) {
	if v == nil || depth > maxValueDepth || h.seen[v] {
		return
	}
	h.seen[v] = true
	switch x := v.(type) {
	case *ssa.Function:
		h.add(x)
		// A middleware given as a function value, as echo takes it, runs
		// what it returns.
		if h.a.analysedFunction(x) && returnsHandler(x.Signature) {
			h.returns(x, depth)
		}
	case *ssa.MakeClosure:
		if fn, ok := x.Fn.(*ssa.Function); ok {
			h.add(fn)
		}
	case *ssa.ChangeType:
		h.follow(x.X, depth+1)
	case *ssa.ChangeInterface:
		h.follow(x.X, depth+1)
	case *ssa.Convert:
		h.follow(x.X, depth+1)
	case *ssa.MakeInterface:
		if _, function := x.X.Type().Underlying().(*types.Signature); !function {
			if method := h.program.MethodSets.MethodSet(x.X.Type()).Lookup(nil, "ServeHTTP"); method != nil {
				h.add(h.program.MethodValue(method))
			}
		}
		h.follow(x.X, depth+1)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			h.follow(edge, depth+1)
		}
	case *ssa.Call:
		h.call(x, depth)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			h.call(call, depth)
		}
	case *ssa.Slice:
		// The array behind a variadic list of handlers.
		if array, ok := x.X.(*ssa.Alloc); ok {
			for _, ref := range referrers(array) {
				if element, ok := ref.(*ssa.IndexAddr); ok {
					for _, use := range referrers(element) {
						if store, ok := use.(*ssa.Store); ok && store.Addr == ssa.Value(element) {
							h.follow(store.Val, depth+1)
						}
					}
				}
			}
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			h.load(x, depth)
		}
	}
}

// call follows what a factory or a middleware returns, and the handlers it
// was given to wrap.
func (h *handlerSearch) call(call *ssa.Call, depth int) {
	common := call.Common()
	if callee := common.StaticCallee(); callee != nil && h.a.analysedFunction(callee) {
		h.returns(callee, depth)
	}
	for _, arg := range common.Args {
		h.follow(arg, depth+1)
	}
}

// returns follows the first result of every return of fn.
func (h *handlerSearch) returns(fn *ssa.Function, depth int) {
	for _, block := range fn.Blocks {
		if ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return); ok && len(ret.Results) > 0 {
			h.follow(ret.Results[0], depth+1)
		}
	}
}

// returnsHandler reports whether the function's first result can serve a
// request: a function, or a type with a ServeHTTP method.
func returnsHandler(signature *types.Signature) bool {
	if signature.Results().Len() == 0 {
		return false
	}
	result := signature.Results().At(0).Type()
	if _, function := result.Underlying().(*types.Signature); function {
		return true
	}
	object, _, _ := types.LookupFieldOrMethod(result, false, nil, "ServeHTTP")
	_, method := object.(*types.Func)
	return method
}

// load follows a handler kept in a variable. A package variable or a field
// written in more than one place names no single handler.
func (h *handlerSearch) load(at *ssa.UnOp, depth int) {
	switch x := at.X.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		if cell, ok := rootCell(x); ok {
			values, _, ok := reachingValues(cell, wholeCell, at, false, nil)
			if ok {
				for _, value := range values {
					h.follow(value, depth+1)
				}
			}
		}
	case *ssa.Global:
		if stores := h.resolver.globalStores[x]; len(stores) == 1 && !h.resolver.globalLeaks[x] {
			h.follow(stores[0].Val, depth+1)
		}
	case *ssa.FieldAddr:
		if key, ok := fieldKeyOf(x.X.Type(), x.Field); ok && !h.resolver.fieldLeaks[key] && len(h.resolver.fieldStores[key]) == 1 {
			h.follow(h.resolver.fieldStores[key][0], depth+1)
		}
	}
}
