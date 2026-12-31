package analyzer

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// This file answers which stores into a local variable a read can see. A
// store that is certainly overwritten before the read does not count; where
// the order cannot be proven, as between the branches of a condition or
// around a closure that writes the variable, every value that can be there
// does.

// wholeCell reads the variable itself rather than one field of it.
const wholeCell = -1

// cellStores are the writes to a local variable, or to one of its fields,
// made by its function and by the closures that capture it.
type cellStores map[*ssa.Store]bool

// cellAccess reports whether a use of the variable that is neither a read,
// a write nor a capture leaves it unchanged.
type cellAccess func(ssa.Instruction) bool

// rootCell returns the variable an address names: a local one, or the one a
// closure captured it from when the closure is made in one place.
func rootCell(address ssa.Value) (*ssa.Alloc, bool) {
	for {
		switch x := address.(type) {
		case *ssa.Alloc:
			return x, true
		case *ssa.FreeVar:
			binding, ok := closureBinding(x)
			if !ok {
				return nil, false
			}
			address = binding
		default:
			return nil, false
		}
	}
}

// closureBinding returns the variable a captured name refers to, when the
// closure is made in one place.
func closureBinding(free *ssa.FreeVar) (ssa.Value, bool) {
	fn := free.Parent()
	index := -1
	for i, candidate := range fn.FreeVars {
		if candidate == free {
			index = i
		}
	}
	var binding ssa.Value
	for _, closure := range closuresOf(fn) {
		if index < 0 || index >= len(closure.Bindings) {
			continue
		}
		if binding != nil && binding != closure.Bindings[index] {
			return nil, false
		}
		binding = closure.Bindings[index]
	}
	return binding, binding != nil
}

// closuresOf returns the places the enclosing function makes fn a closure.
func closuresOf(fn *ssa.Function) []*ssa.MakeClosure {
	parent := fn.Parent()
	if parent == nil {
		return nil
	}
	var closures []*ssa.MakeClosure
	for _, block := range parent.Blocks {
		for _, instr := range block.Instrs {
			if closure, ok := instr.(*ssa.MakeClosure); ok && closure.Fn == ssa.Value(fn) {
				closures = append(closures, closure)
			}
		}
	}
	return closures
}

// collectCell gathers the stores that can change the variable, and reports
// false when something else can: its address is handed out.
func collectCell(cell *ssa.Alloc, field int, allowed cellAccess) (cellStores, bool) {
	stores := cellStores{}
	seen := map[ssa.Value]bool{}
	var visit func(address ssa.Value) bool
	visit = func(address ssa.Value) bool {
		if seen[address] {
			return true
		}
		seen[address] = true
		for _, ref := range referrers(address) {
			switch x := ref.(type) {
			case *ssa.Store:
				if x.Addr != address || x.Val == address {
					return false
				}
				stores[x] = true
			case *ssa.UnOp, *ssa.DebugRef:
			case *ssa.FieldAddr:
				if field == wholeCell || x.X != address {
					return false
				}
				// What is done with another field does not change this one.
				if x.Field != field {
					if allowed == nil && !onlyFieldUses(x, nil) {
						return false
					}
					continue
				}
				if !onlyFieldUses(x, stores) {
					return false
				}
			case *ssa.MakeClosure:
				fn, ok := x.Fn.(*ssa.Function)
				if !ok {
					return false
				}
				for i, binding := range x.Bindings {
					if binding == address && !visit(fn.FreeVars[i]) {
						return false
					}
				}
			default:
				if allowed == nil || !allowed(ref) {
					return false
				}
			}
		}
		return true
	}
	return stores, visit(cell)
}

// onlyFieldUses reports whether a field address is only read and written,
// adding the writes to stores when it is given.
func onlyFieldUses(address *ssa.FieldAddr, stores cellStores) bool {
	for _, ref := range referrers(address) {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != ssa.Value(address) {
				return false
			}
			if stores != nil {
				stores[x] = true
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return false
		}
	}
	return true
}

// reachingValues returns what a read at the instruction can see, and whether
// it can see the variable before anything is stored. later is set when the
// read happens at some time after the instruction, not at it.
func reachingValues(cell *ssa.Alloc, field int, at ssa.Instruction, later bool, allowed cellAccess) (values []ssa.Value, zero bool, ok bool) {
	stores, ok := collectCell(cell, field, allowed)
	if !ok {
		return nil, false, false
	}
	found := cellStores{}
	reading := at.Parent()
	type point struct {
		at    ssa.Instruction
		later bool
	}
	points := []point{{at: at, later: later}}
	visitedPoints := map[point]bool{}
	for len(points) > 0 {
		current := points[0]
		points = points[1:]
		if visitedPoints[current] {
			continue
		}
		visitedPoints[current] = true
		fn := current.at.Parent()
		if current.later {
			for _, store := range storesAfter(current.at, stores) {
				found[store] = true
			}
		}
		entered, reachedZero := storesBefore(current.at, cell, stores, found)
		zero = zero || reachedZero
		if !entered {
			continue
		}
		// The function is entered without a store of its own: the variable
		// is as it was where the closure was made, or later.
		closures := closuresOf(fn)
		if fn == cell.Parent() || len(closures) == 0 {
			return nil, false, false
		}
		for store := range stores {
			if store.Parent() == fn {
				found[store] = true
			}
		}
		for _, closure := range closures {
			points = append(points, point{at: closure, later: true})
		}
	}
	// A closure may run at any time, so what it writes can always be there.
	for store := range stores {
		if store.Parent() != reading && store.Parent() != cell.Parent() {
			found[store] = true
		}
	}
	for store := range found {
		if field == wholeCell || store.Addr != ssa.Value(cell) && !isCellAddress(store.Addr, cell) {
			values = append(values, store.Val)
			continue
		}
		// The whole struct is assigned: a zero value, or a copy of another
		// local one, which is how a literal reaches a variable.
		switch value := store.Val.(type) {
		case *ssa.Const:
			if value.Value != nil {
				return nil, false, false
			}
			zero = true
		case *ssa.UnOp:
			source, ok := value.X.(*ssa.Alloc)
			if !ok || value.Op != token.MUL || source == cell {
				return nil, false, false
			}
			copied, copiedZero, ok := reachingValues(source, field, value, false, allowed)
			if !ok {
				return nil, false, false
			}
			values = append(values, copied...)
			zero = zero || copiedZero
		default:
			return nil, false, false
		}
	}
	return values, zero, true
}

// isCellAddress reports whether the address is the variable itself as a
// closure names it, not one of its fields.
func isCellAddress(address ssa.Value, cell *ssa.Alloc) bool {
	root, ok := rootCell(address)
	return ok && root == cell
}

// storesBefore walks back from the instruction to the nearest store on every
// path. entered reports that a path reaches the start of the function, and
// zero that one reaches the variable's creation.
func storesBefore(at ssa.Instruction, cell *ssa.Alloc, stores, found cellStores) (entered, zero bool) {
	visited := map[*ssa.BasicBlock]bool{}
	var walk func(block *ssa.BasicBlock, end int)
	walk = func(block *ssa.BasicBlock, end int) {
		for i := end - 1; i >= 0; i-- {
			switch x := block.Instrs[i].(type) {
			case *ssa.Store:
				if stores[x] {
					found[x] = true
					return
				}
			case *ssa.Alloc:
				if x == cell {
					zero = true
					return
				}
			}
		}
		if len(block.Preds) == 0 {
			entered = true
			return
		}
		for _, pred := range block.Preds {
			if !visited[pred] {
				visited[pred] = true
				walk(pred, len(pred.Instrs))
			}
		}
	}
	walk(at.Block(), instructionIndex(at))
	return entered, zero
}

// storesAfter returns the stores that can run after the instruction.
func storesAfter(at ssa.Instruction, stores cellStores) []*ssa.Store {
	var out []*ssa.Store
	scan := func(block *ssa.BasicBlock, start int) {
		for _, instr := range block.Instrs[start:] {
			if store, ok := instr.(*ssa.Store); ok && stores[store] {
				out = append(out, store)
			}
		}
	}
	scan(at.Block(), instructionIndex(at)+1)
	visited := map[*ssa.BasicBlock]bool{}
	queue := append([]*ssa.BasicBlock(nil), at.Block().Succs...)
	for len(queue) > 0 {
		block := queue[0]
		queue = queue[1:]
		if visited[block] {
			continue
		}
		visited[block] = true
		scan(block, 0)
		queue = append(queue, block.Succs...)
	}
	return out
}

func instructionIndex(at ssa.Instruction) int {
	for i, instr := range at.Block().Instrs {
		if instr == at {
			return i
		}
	}
	return len(at.Block().Instrs)
}

// templateValues returns what a field of a certificate template can hold
// when the call reads it, or when the function that builds the template
// returns it, for a template nothing but certificate-creating calls can see.
func templateValues(alloc *ssa.Alloc, name string, use ssa.CallInstruction) (values []ssa.Value, zero bool, ok bool) {
	field, ok := fieldIndex(alloc.Type(), name)
	if !ok {
		return nil, false, false
	}
	allowed := func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case ssa.CallInstruction:
			return x == use || isCreateCertificate(x.Common())
		case *ssa.Return:
			return true
		}
		return false
	}
	if use.Parent() == alloc.Parent() {
		// A deferred or concurrent call reads the template later.
		_, now := use.(*ssa.Call)
		return reachingValues(alloc, field, use, !now, allowed)
	}
	returned := false
	for _, ref := range referrers(alloc) {
		if _, ok := ref.(*ssa.Return); !ok {
			continue
		}
		at, atZero, ok := reachingValues(alloc, field, ref, false, allowed)
		if !ok {
			return nil, false, false
		}
		returned = true
		values = append(values, at...)
		zero = zero || atZero
	}
	return values, zero, returned
}

// fieldIndex is the index of the named field of the struct typ points to.
func fieldIndex(typ types.Type, name string) (int, bool) {
	pointer, ok := typ.Underlying().(*types.Pointer)
	if !ok {
		return 0, false
	}
	strct, ok := pointer.Elem().Underlying().(*types.Struct)
	if !ok {
		return 0, false
	}
	for i := range strct.NumFields() {
		if strct.Field(i).Name() == name {
			return i, true
		}
	}
	return 0, false
}
