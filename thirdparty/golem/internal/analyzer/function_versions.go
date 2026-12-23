package analyzer

import (
	"path/filepath"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// separateFunctionVersions keeps functions of different module versions apart
// before module reports are merged. Function ids are the SSA names, which carry
// no version, so two modules selecting different versions of a dependency would
// otherwise meet on one node that has only one of the two. The first module in
// merge order keeps the plain id; a later one with another version gets the
// version, or for a local module its directory, appended in brackets.
func separateFunctionVersions(reports []*model.Report, root string) {
	first := map[string]string{}
	for _, report := range reports {
		renames := map[string]string{}
		claim := func(id string, module *model.Module) {
			identity, label := moduleIdentity(module, root)
			if id == "" || identity == "" {
				return
			}
			if known, ok := first[id]; !ok {
				first[id] = identity
			} else if known != identity {
				renamed := id + " [" + label + "]"
				renames[id] = renamed
				first[renamed] = identity
			}
		}
		if report.CallGraph != nil {
			for _, node := range report.CallGraph.Nodes {
				claim(node.ID, node.Module)
			}
			for _, node := range report.CallGraph.LiteralNodes {
				claim(node.ID, node.Module)
			}
		}
		if report.DataFlow != nil {
			for _, summary := range report.DataFlow.Summaries {
				claim(summary.FunctionID, moduleOfPackage(report.Modules, summary.PackagePath))
			}
		}
		renameFunctions(report, renames)
	}
}

// moduleIdentity tells the builds of a module apart. A local module, whether
// the main one or a replacement by directory, is its directory; any other is
// its path and version with what replaces it. Standard library functions have
// no module and are never told apart.
func moduleIdentity(module *model.Module, root string) (identity, label string) {
	if module == nil {
		return "", ""
	}
	effective := module
	if module.Replace != nil {
		effective = module.Replace
	}
	if effective.Version == "" && effective.Dir != "" {
		label = effective.Dir
		if rel, err := filepath.Rel(root, effective.Dir); err == nil {
			label = filepath.ToSlash(rel)
		}
		return "dir:" + effective.Dir, module.Path + "@" + label
	}
	label = effective.Path + "@" + effective.Version
	return module.Path + "@" + module.Version + "=>" + label, label
}

// moduleOfPackage returns the module with the longest path that holds pkgPath.
func moduleOfPackage(modules []model.Module, pkgPath string) *model.Module {
	var best *model.Module
	for i := range modules {
		path := modules[i].Path
		if (pkgPath == path || strings.HasPrefix(pkgPath, path+"/")) && (best == nil || len(path) > len(best.Path)) {
			best = &modules[i]
		}
	}
	return best
}

// renameFunctions applies new function ids to everything in one report that
// refers to them.
func renameFunctions(report *model.Report, renames map[string]string) {
	if len(renames) == 0 {
		return
	}
	rename := func(id *string) {
		if renamed, ok := renames[*id]; ok {
			*id = renamed
		}
	}
	renameAll := func(ids []string) {
		for i := range ids {
			rename(&ids[i])
		}
	}
	for i := range report.APIEndpoints {
		renameAll(report.APIEndpoints[i].HandlerFunctions)
	}
	for i := range report.NativeBoundary {
		rename(&report.NativeBoundary[i].GoFunctionID)
	}
	if df := report.DataFlow; df != nil {
		for i := range df.Nodes {
			rename(&df.Nodes[i].FunctionID)
		}
		for i := range df.Summaries {
			rename(&df.Summaries[i].FunctionID)
		}
	}
	cg := report.CallGraph
	if cg == nil {
		return
	}
	for i := range cg.Nodes {
		rename(&cg.Nodes[i].ID)
	}
	edgeIDs := map[string]string{}
	for i := range cg.Edges {
		edge := &cg.Edges[i]
		source, target := edge.SourceID, edge.TargetID
		rename(&edge.SourceID)
		rename(&edge.TargetID)
		if source != edge.SourceID || target != edge.TargetID {
			id := stableEdgeID(edge.SourceID, edge.TargetID, edge.Position, edge.CallType)
			if edge.Collapsed {
				id = stableEdgeID(edge.SourceID, edge.TargetID, model.Position{}, "collapsed")
			}
			edgeIDs[edge.ID], edge.ID = id, id
		}
	}
	for i := range cg.LiteralNodes {
		rename(&cg.LiteralNodes[i].ID)
	}
	for i := range cg.LiteralEdges {
		rename(&cg.LiteralEdges[i].SourceID)
		rename(&cg.LiteralEdges[i].TargetID)
	}
	for i := range cg.Roots {
		rename(&cg.Roots[i].ID)
	}
	if cg.Reachability == nil {
		return
	}
	for i := range cg.Reachability.Nodes {
		rename(&cg.Reachability.Nodes[i].NodeID)
		renameAll(cg.Reachability.Nodes[i].RootIDs)
	}
	for _, path := range cg.Reachability.Paths {
		renameAll(path.NodeIDs)
		for i := range path.EdgeIDs {
			if id, ok := edgeIDs[path.EdgeIDs[i]]; ok {
				path.EdgeIDs[i] = id
			}
		}
	}
}
