package analyzer

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// This file finds the writes to a crypto/tls.Config field that are certainly
// overwritten before anything can read the configuration: those are not
// settings of the program. A write is kept whenever one path reads, hands out
// or leaves the configuration without writing the field again.

// assignsTLSFields reports whether a package of the analysed modules assigns a
// reported tls.Config field. Without such an assignment nothing is ever
// overwritten and the SSA form is not needed.
func assignsTLSFields(pkgs []*packages.Package) bool {
	for _, pkg := range pkgs {
		if pkg == nil || pkg.TypesInfo == nil {
			continue
		}
		found := false
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				stmt, ok := n.(*ast.AssignStmt)
				if !ok {
					return !found
				}
				for _, lhs := range stmt.Lhs {
					selector, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
					if !ok || !tlsConfigFields[selector.Sel.Name] {
						continue
					}
					if owner, ok := fieldOwnerTypePath(pkg, selector); ok && owner == "crypto/tls.Config" {
						found = true
					}
				}
				return !found
			})
			if found {
				return true
			}
		}
	}
	return false
}

// overwrittenTLSWrites returns the positions of the dead writes, as go/ssa
// places a store: at the colon of a keyed literal element and at the field
// name of an assignment. A generic function's write is dead only when it is
// dead in every instantiation.
func overwrittenTLSWrites(ctx *ssaContext, pkgs []*packages.Package) map[token.Pos]bool {
	local := map[*types.Package]bool{}
	for _, pkg := range pkgs {
		if pkg != nil && pkg.Types != nil {
			local[pkg.Types] = true
		}
	}
	dead := map[token.Pos]bool{}
	live := map[token.Pos]bool{}
	for _, fn := range ctx.functions {
		if !declaredIn(fn, local) {
			continue
		}
		for _, block := range fn.Blocks {
			for index, instr := range block.Instrs {
				store, ok := instr.(*ssa.Store)
				if !ok || !store.Pos().IsValid() {
					continue
				}
				address, ok := store.Addr.(*ssa.FieldAddr)
				if !ok || !isTLSConfigPointer(address.X.Type()) || !tlsConfigFields[fieldName(address)] {
					continue
				}
				object := tlsObjectOf(address.X)
				walk := &tlsWalk{field: address.Field, visited: map[tlsPoint]bool{}}
				if walk.read(object, block, index+1, published(object, store)) {
					live[store.Pos()] = true
				} else {
					dead[store.Pos()] = true
				}
			}
		}
	}
	for pos := range live {
		delete(dead, pos)
	}
	return dead
}

func declaredIn(fn *ssa.Function, local map[*types.Package]bool) bool {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	return fn.Pkg != nil && local[fn.Pkg.Pkg]
}

func isTLSConfigPointer(typ types.Type) bool {
	pointer, ok := typ.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "crypto/tls" && named.Obj().Name() == "Config"
}

func fieldName(address *ssa.FieldAddr) string {
	pointer, ok := address.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return ""
	}
	strct, ok := pointer.Elem().Underlying().(*types.Struct)
	if !ok {
		return ""
	}
	return strct.Field(address.Field).Name()
}

// placeStores returns the stores into the local variable, or the field of a
// local struct, that an address names.
func placeStores(address ssa.Value) (holder *ssa.Alloc, stores []*ssa.Store, ok bool) {
	switch x := address.(type) {
	case *ssa.Alloc:
		for _, ref := range referrers(x) {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(x) {
				stores = append(stores, store)
			}
		}
		return x, stores, true
	case *ssa.FieldAddr:
		holder, ok := x.X.(*ssa.Alloc)
		if !ok {
			return nil, nil, false
		}
		for _, other := range referrers(holder) {
			field, ok := other.(*ssa.FieldAddr)
			if !ok || field.Field != x.Field {
				continue
			}
			for _, ref := range referrers(field) {
				if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(field) {
					stores = append(stores, store)
				}
			}
		}
		return holder, stores, true
	}
	return nil, nil, false
}

// tlsObjectOf follows a pointer read back from a variable or struct field that
// is stored once to the value stored there.
func tlsObjectOf(value ssa.Value) ssa.Value {
	for range 8 {
		load, ok := value.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			return value
		}
		_, stores, ok := placeStores(load.X)
		if !ok || len(stores) != 1 {
			return value
		}
		value = stores[0].Val
	}
	return value
}

// tlsUses are the instructions that can read a configuration: every use of the
// pointer, or of a struct that holds it, other than writing fields and keeping
// the pointer in a local place. clones are the calls that copy it.
func tlsUses(object ssa.Value, field int) (uses map[ssa.Instruction]bool, clones map[ssa.Instruction]bool) {
	uses, clones = map[ssa.Instruction]bool{}, map[ssa.Instruction]bool{}
	seen := map[ssa.Value]bool{}
	var pointer func(value ssa.Value)
	var holder func(alloc *ssa.Alloc)
	// kept follows a pointer stored into a local place.
	kept := func(store *ssa.Store) bool {
		alloc, stores, ok := placeStores(store.Addr)
		if !ok || len(stores) != 1 {
			return false
		}
		holder(alloc)
		return true
	}
	holder = func(alloc *ssa.Alloc) {
		if seen[alloc] {
			return
		}
		seen[alloc] = true
		for _, ref := range referrers(alloc) {
			switch x := ref.(type) {
			case *ssa.FieldAddr:
				for _, use := range referrers(x) {
					switch y := use.(type) {
					case *ssa.UnOp:
						if _, stores, ok := placeStores(x); ok && len(stores) == 1 && tlsObjectOf(y) == object {
							pointer(y)
						}
					case *ssa.Store, *ssa.DebugRef:
					default:
						uses[use] = true
					}
				}
			case *ssa.UnOp:
				// Loading a local variable that holds the pointer; a copy of
				// a struct that holds it can be read by anything.
				if _, stores, ok := placeStores(alloc); ok && len(stores) == 1 && tlsObjectOf(x) == object {
					pointer(x)
				} else {
					uses[x] = true
				}
			case *ssa.Store:
				if x.Val == ssa.Value(alloc) && !kept(x) {
					uses[x] = true
				}
			case *ssa.DebugRef:
			default:
				uses[ref] = true
			}
		}
	}
	pointer = func(value ssa.Value) {
		if seen[value] {
			return
		}
		seen[value] = true
		for _, ref := range referrers(value) {
			switch x := ref.(type) {
			case *ssa.FieldAddr:
				for _, use := range referrers(x) {
					switch y := use.(type) {
					case *ssa.Store:
						if y.Addr != ssa.Value(x) {
							uses[y] = true
						}
					case *ssa.UnOp:
						if x.Field == field {
							uses[y] = true
						}
					case *ssa.DebugRef:
					default:
						uses[use] = true
					}
				}
			case *ssa.Store:
				if x.Val == value && !kept(x) {
					uses[x] = true
				}
			case *ssa.Call:
				if callee := x.Call.StaticCallee(); callee != nil && callee.String() == "(*crypto/tls.Config).Clone" {
					clones[x] = true
					continue
				}
				uses[x] = true
			case *ssa.DebugRef:
			default:
				uses[ref] = true
			}
		}
	}
	pointer(object)
	return uses, clones
}

// fresh reports whether the function itself made the configuration.
func fresh(object ssa.Value) bool {
	switch x := object.(type) {
	case *ssa.Alloc:
		return true
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return callee != nil && callee.String() == "(*crypto/tls.Config).Clone"
	}
	return false
}

// published reports whether something outside the function may hold the
// configuration when the instruction runs.
func published(object ssa.Value, at ssa.Instruction) bool {
	if !fresh(object) {
		return true
	}
	uses, _ := tlsUses(object, -1)
	for use := range uses {
		if use.Block() == at.Block() && instructionIndex(use) < instructionIndex(at) {
			return true
		}
		if use.Block() != at.Block() && blockReaches(use.Block(), at.Block()) {
			return true
		}
	}
	return false
}

func blockReaches(from, to *ssa.BasicBlock) bool {
	seen := map[*ssa.BasicBlock]bool{}
	queue := []*ssa.BasicBlock{from}
	for len(queue) > 0 {
		for _, next := range queue[0].Succs {
			if next == to {
				return true
			}
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
		queue = queue[1:]
	}
	return false
}

type tlsPoint struct {
	object ssa.Value
	block  *ssa.BasicBlock
	start  int
	cloned bool
}

type tlsWalk struct {
	field   int
	visited map[tlsPoint]bool
}

// read reports whether the value the field of object holds at this point can
// be read before the field is written again.
func (w *tlsWalk) read(object ssa.Value, block *ssa.BasicBlock, start int, shared bool) bool {
	uses, clones := tlsUses(object, w.field)
	var walk func(block *ssa.BasicBlock, start int, cloned bool) bool
	walk = func(block *ssa.BasicBlock, start int, cloned bool) bool {
		point := tlsPoint{object, block, start, cloned}
		if w.visited[point] {
			return false
		}
		w.visited[point] = true
		// The value lives on in this object unless a copy took it and nothing
		// else holds the original.
		atEnd := shared || !cloned
		for _, instr := range block.Instrs[start:] {
			switch x := instr.(type) {
			case *ssa.Store:
				if x.Addr == object {
					return false
				}
				if address, ok := x.Addr.(*ssa.FieldAddr); ok && address.Field == w.field && isTLSConfigPointer(address.X.Type()) && tlsObjectOf(address.X) == object {
					return false
				}
			case *ssa.Alloc:
				// A loop makes a new one; this one is done with.
				if ssa.Value(x) == object {
					return atEnd
				}
			}
			if clones[instr] {
				call := instr.(*ssa.Call)
				if w.read(call, call.Block(), instructionIndex(call)+1, false) {
					return true
				}
				cloned, atEnd = true, shared
				continue
			}
			if uses[instr] {
				return true
			}
			if shared {
				switch instr.(type) {
				case ssa.CallInstruction, *ssa.Send, *ssa.MapUpdate:
					return true
				}
			}
		}
		if len(block.Succs) == 0 {
			return atEnd
		}
		for _, next := range block.Succs {
			if walk(next, 0, cloned) {
				return true
			}
		}
		return false
	}
	return walk(block, start, false)
}
