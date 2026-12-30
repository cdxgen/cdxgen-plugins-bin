package seam

import (
	"go/token"
	"strconv"
)

// Step is an immutable node in a taint propagation chain. Each step records one
// hop — a call return, a store, a load, an interprocedural transfer — and links
// back to the previous hop through Parent, so a label always knows the whole
// route it travelled.
//
// A step carries everything needed to materialise a report node, rather than a
// node identifier alone. Nodes are therefore registered only for paths that
// actually reach a sink: the report never contains an unreferenced node, and a
// slice can never reference a node the report does not define.
type Step struct {
	// Kind is the node kind, such as "call", "store" or "load".
	Kind string
	// EdgeKind describes the transfer, such as "call-return" or "store".
	EdgeKind string
	// Name and Symbol describe the program element at this hop.
	Name   string
	Symbol string
	// Type is the Go type of the value at this hop, when known.
	Type string
	// FunctionID is the enclosing SSA function.
	FunctionID string
	// PackagePath is the package the hop occurs in, used for module attribution.
	PackagePath string
	// FieldPath records an access path traversed at this hop.
	FieldPath string
	// Pos is the source position.
	Pos token.Pos
	// CrossesDependency marks a hop that leaves the module under analysis.
	CrossesDependency bool
	// Properties carries node attributes that only some hops have, such as a
	// sanitizer's sanitizesCategories. It reaches the report unchanged.
	Properties map[string]string
	// Parent is the previous hop, closer to the source. A nil parent means the
	// previous hop is the source itself.
	Parent *Step

	// Cached by Depth and header. A step does not change once a route is
	// compared, so both stay valid.
	depth      int
	headerText string
}

// NodeID returns the deterministic identifier for this hop's report node.
//
// Identity is the program location and role, never a counter: the same hop
// discovered twice during a fixpoint must produce the same node, or the
// analysis cannot converge and its output cannot be compared between runs.
func (s *Step) NodeID(positionKey string) string {
	if s == nil {
		return ""
	}
	return stableID("seam-node", s.Kind, s.FunctionID, s.Symbol, s.Name, s.FieldPath, positionKey)
}

// EdgeID returns the deterministic identifier for the edge into this hop.
func (s *Step) EdgeID(previousNodeID, nodeID string) string {
	if s == nil || previousNodeID == "" || nodeID == "" {
		return ""
	}
	return stableID("seam-edge", previousNodeID, nodeID, s.EdgeKind)
}

// Depth returns the number of hops from the source to this step.
func (s *Step) Depth() int {
	if s == nil {
		return 0
	}
	if s.depth == 0 {
		// Walked in a loop, because a route can be longer than a stack allows.
		depth := 0
		for cur := s; cur != nil; cur = cur.Parent {
			if cur.depth != 0 {
				depth += cur.depth
				break
			}
			depth++
		}
		s.depth = depth
	}
	return s.depth
}

// Chain returns the steps from source to this step, in order.
func (s *Step) Chain() []*Step {
	var reversed []*Step
	for cur := s; cur != nil; cur = cur.Parent {
		reversed = append(reversed, cur)
	}
	chain := make([]*Step, 0, len(reversed))
	for i := len(reversed) - 1; i >= 0; i-- {
		chain = append(chain, reversed[i])
	}
	return chain
}

// header describes this hop alone, for the comparison of routes.
func (s *Step) header() string {
	if s.headerText == "" {
		s.headerText = s.Kind + "|" + s.Symbol + "|" + strconv.Itoa(int(s.Pos)) + ";"
	}
	return s.headerText
}

// routeBefore orders two routes of the same length, from the last hop back to
// the source, so that one of them can be chosen canonically. Routes that join
// are equal from there on, which is where most comparisons end.
func routeBefore(a, b *Step) bool {
	for ; a != b && a != nil && b != nil; a, b = a.Parent, b.Parent {
		if left, right := a.header(), b.header(); left != right {
			return left < right
		}
	}
	return a == nil && b != nil
}

func (s *Step) String() string {
	if s == nil {
		return "<source>"
	}
	return "step[" + s.EdgeKind + " " + s.Symbol + "]"
}
