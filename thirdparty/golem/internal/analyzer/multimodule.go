package analyzer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// analyzeAcrossChildModules analyses every module of the plan on its own and
// merges the reports.
func analyzeAcrossChildModules(options Options, plan modulePlan, absDir string, progress *progressLogger) (*model.Report, error) {
	progress.Logf("analysing %d modules one at a time", len(plan.modules))
	options.applications = &applicationPackages{loadedBy: map[string][]string{}}
	results := make([]*model.Report, len(plan.modules))
	errs := make([]error, len(plan.modules))
	for _, i := range applicationsFirst(plan.modules, options.overlay) {
		child := options
		child.Dir = plan.modules[i].dir
		child.NoRecurse = true
		child.goWork = plan.modules[i].goWork
		results[i], errs[i] = Analyze(child)
	}
	var reports []*model.Report
	var moduleDirs, failures []string
	for i, module := range plan.modules {
		if errs[i] != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", module.dir, errs[i]))
			continue
		}
		reports = append(reports, results[i])
		moduleDirs = append(moduleDirs, module.dir)
	}
	if len(reports) == 0 {
		return nil, fmt.Errorf("failed to analyze discovered modules: %s", strings.Join(failures, "; "))
	}
	var loadFailure string
	loaded := 0
	for i, report := range reports {
		dropDeltasOfOtherModules(report, moduleDirs[i], moduleDirs)
		if report.LoadFailure == "" {
			loaded += len(report.Packages)
			continue
		}
		message := fmt.Sprintf("%s: %s", moduleDirs[i], report.LoadFailure)
		report.Diagnostics = append(report.Diagnostics, model.Diagnostic{Kind: "recurse", Message: message})
		if loadFailure == "" {
			loadFailure = message
		}
	}
	separateFunctionVersions(reports, absDir)
	merged := reports[0]
	for _, report := range reports[1:] {
		mergeReports(merged, report)
	}
	if loaded > 0 {
		loadFailure = ""
	}
	merged.LoadFailure = loadFailure
	// One module that was not answered may use what the others do not.
	merged.LoadIncomplete = merged.LoadIncomplete || len(failures) > 0 || len(plan.diagnostics) > 0
	merged.Runtime.ModulesComplete = !merged.LoadIncomplete && len(merged.Packages) > 0
	for _, failure := range failures {
		merged.Diagnostics = append(merged.Diagnostics, model.Diagnostic{Kind: "recurse", Message: failure})
	}
	merged.Diagnostics = append(merged.Diagnostics, plan.diagnostics...)
	merged.RootModules = uniqueModules(merged.RootModules)
	merged.Modules = uniqueModules(merged.Modules)
	if plan.workspaceUses > 0 && merged.SupplyChain != nil {
		merged.SupplyChain.GoWorkPresent = true
		merged.SupplyChain.WorkspaceModuleCount = plan.workspaceUses
	}
	merged.Runtime.WorkingDir = absDir
	merged.Runtime.Patterns = append([]string{}, options.Patterns...)
	merged.Runtime.BuildTags = append([]string{}, options.BuildTags...)
	merged.Runtime.Tests = options.Tests
	merged.Options.Directory = absDir
	merged.Options.NoRecurse = options.NoRecurse
	merged.Options.IncludeAllFlows = options.IncludeAllFlows
	merged.Options.Patterns = append([]string{}, options.Patterns...)
	merged.Options.BuildTags = append([]string{}, options.BuildTags...)
	merged.Options.Tests = options.Tests
	merged.Options.IncludeStdlib = options.IncludeStdlib
	merged.Options.IncludeLocal = options.IncludeLocal
	merged.Options.CallGraphMode = options.CallGraphMode
	merged.Options.DataFlowMode = options.DataFlowMode
	merged.Options.DataFlowCallGraphMode = options.DataFlowCallGraphMode
	applyReportView(merged, options)
	// The counters of the first module are cleared, because populateStats adds
	// to some of them.
	merged.Stats = model.Stats{}
	a := &Analyzer{}
	a.populateStats(merged)
	sortReport(merged)
	return merged, nil
}

// uniqueModules drops the entries that two module loads both reported and
// orders the rest the way a single load does. Two versions of one module are
// different entries.
func uniqueModules(modules []model.Module) []model.Module {
	byKey := map[string]*model.Module{}
	for i := range modules {
		module := modules[i]
		key := moduleKey(&module)
		if module.Replace != nil {
			key += "=>" + moduleKey(module.Replace)
		}
		if seen := byKey[key]; seen != nil {
			seen.Main = seen.Main || module.Main
			continue
		}
		byKey[key] = &module
	}
	return sortedModules(byKey)
}

// dropDeltasOfOtherModules removes the build shape entries a module load
// recorded for files that belong to another analysed module. The walk behind
// them starts at the module directory and so also sees nested modules.
func dropDeltasOfOtherModules(report *model.Report, moduleDir string, moduleDirs []string) {
	kept := report.BuildShapeDeltas[:0]
	for _, delta := range report.BuildShapeDeltas {
		owned := true
		for _, other := range moduleDirs {
			if other != moduleDir && isWithin(other, delta.Path) && isWithin(moduleDir, other) {
				owned = false
				break
			}
		}
		if owned {
			kept = append(kept, delta)
		}
	}
	report.BuildShapeDeltas = kept
}

func mergeReports(dst *model.Report, src *model.Report) {
	if dst == nil || src == nil {
		return
	}
	dst.RootModules = append(dst.RootModules, src.RootModules...)
	dst.Modules = append(dst.Modules, src.Modules...)
	dst.Packages = append(dst.Packages, src.Packages...)
	dst.Files = append(dst.Files, src.Files...)
	dst.Imports = append(dst.Imports, src.Imports...)
	dst.Declarations = append(dst.Declarations, src.Declarations...)
	dst.Usages = append(dst.Usages, src.Usages...)
	dst.BuildDirectives = append(dst.BuildDirectives, src.BuildDirectives...)
	dst.NativeArtifacts = append(dst.NativeArtifacts, src.NativeArtifacts...)
	dst.APIEndpoints = dedupeEndpoints(append(dst.APIEndpoints, src.APIEndpoints...))
	dst.ExternalURLs = dedupeExternalURLs(append(dst.ExternalURLs, src.ExternalURLs...))
	// Services are a grouping of the endpoints and URLs, so they are rebuilt
	// rather than appended: two modules naming one host share one service.
	if len(dst.APIEndpoints) > 0 || len(dst.ExternalURLs) > 0 {
		dst.Services = servicesFromEndpointFacts(dst.APIEndpoints, dst.ExternalURLs)
	} else {
		dst.Services = append(dst.Services, src.Services...)
	}
	dst.NativeBoundary = appendUniqueBy(dst.NativeBoundary, src.NativeBoundary, func(c model.NativeCall) string {
		return stableID(c.ID, c.GoSymbol, c.Position.Filename, fmt.Sprint(c.Position.Line), fmt.Sprint(c.Position.Column))
	})
	dst.BuildShapeDeltas = appendUniqueBy(dst.BuildShapeDeltas, src.BuildShapeDeltas, func(d model.BuildShapeDelta) string { return d.Path })
	dst.SecuritySignals = dedupeSignals(append(dst.SecuritySignals, src.SecuritySignals...))
	dst.MemorySafetyFindings = dedupeMemorySafetyFindings(append(dst.MemorySafetyFindings, src.MemorySafetyFindings...))
	dst.Crypto = mergeCryptoEvidence(dst.Crypto, src.Crypto)
	dst.SupplyChain = mergeSupplyChainEvidence(dst.SupplyChain, src.SupplyChain)
	dst.Cgo = mergeCgoEvidence(dst.Cgo, src.Cgo)
	dst.Diagnostics = append(dst.Diagnostics, src.Diagnostics...)
	dst.LoadIncomplete = dst.LoadIncomplete || src.LoadIncomplete
	if dst.LoadedPackages == nil {
		dst.LoadedPackages = map[string]bool{}
	}
	for path := range src.LoadedPackages {
		dst.LoadedPackages[path] = true
	}
	dst.Runtime.CgoOnlyImports = mergeCgoOnlyImports(dst.Runtime.CgoOnlyImports, src.Runtime.CgoOnlyImports, dst.LoadedPackages)
	if src.CallGraph != nil {
		if dst.CallGraph == nil {
			dst.CallGraph = src.CallGraph
		} else {
			mergeCallGraphs(dst.CallGraph, src.CallGraph)
		}
	}
	if src.DataFlow != nil {
		if dst.DataFlow == nil {
			dst.DataFlow = src.DataFlow
		} else {
			mergeDataFlowAggregateStats(&dst.DataFlow.Stats, src.DataFlow.Stats)
			dst.DataFlow.Nodes = appendUniqueDataFlowNodes(dst.DataFlow.Nodes, src.DataFlow.Nodes)
			dst.DataFlow.Edges = appendUniqueDataFlowEdges(dst.DataFlow.Edges, src.DataFlow.Edges)
			dst.DataFlow.Slices = appendUniqueDataFlowSlices(dst.DataFlow.Slices, src.DataFlow.Slices)
			dst.DataFlow.Summaries = appendUniqueDataFlowSummaries(dst.DataFlow.Summaries, src.DataFlow.Summaries)
			if dst.DataFlow.Patterns == nil {
				dst.DataFlow.Patterns = src.DataFlow.Patterns
			}
			dst.DataFlow.Diagnostics = append(dst.DataFlow.Diagnostics, src.DataFlow.Diagnostics...)
			dst.DataFlow.SliceReachability = mergeSliceReachability(dst.DataFlow.SliceReachability, src.DataFlow.SliceReachability)
			recomputeDataFlowStats(dst.DataFlow)
			dst.DataFlow.Stats.SummaryCount = len(dst.DataFlow.Summaries)
			dst.DataFlow.Stats.TruncationReasons = dataFlowTruncationReasons(dst.DataFlow.Diagnostics)
			dst.DataFlow.Stats.Truncated = len(dst.DataFlow.Stats.TruncationReasons) > 0
		}
	}
}

func mergeDataFlowAggregateStats(dst *model.DataFlowStats, src model.DataFlowStats) {
	if dst == nil {
		return
	}
	dst.CandidateFunctionCount += src.CandidateFunctionCount
	dst.FunctionCount += src.FunctionCount
	dst.SkippedFunctionCount += src.SkippedFunctionCount
	dst.InstructionCount += src.InstructionCount
	dst.ElapsedMillis += src.ElapsedMillis
	if src.WorkerCount > dst.WorkerCount {
		dst.WorkerCount = src.WorkerCount
	}
}

// mergeCgoEvidence folds one child module's cgo object into another. Mode,
// toolchain and the environment override names come from the first child that
// reported them (the children of one run share them); counts and per-package
// summaries accumulate, and a package reached through two children keeps the
// loader's attribution.
func mergeCgoEvidence(dst, src *model.CgoEvidence) *model.CgoEvidence {
	if src == nil {
		return dst
	}
	if dst == nil {
		copied := *src
		copied.Packages = append([]model.CgoPackageSummary{}, src.Packages...)
		copied.RiskyFlags = append([]string{}, src.RiskyFlags...)
		copied.RiskCategories = append([]string{}, src.RiskCategories...)
		copied.EnvOverrideNames = append([]string{}, src.EnvOverrideNames...)
		copied.CallSites = append([]model.NativeCallSite{}, src.CallSites...)
		return &copied
	}
	if dst.Mode == "" {
		dst.Mode = src.Mode
	}
	if dst.ToolchainVersion == "" {
		dst.ToolchainVersion = src.ToolchainVersion
		dst.ToolchainPatched = src.ToolchainPatched
	}
	seen := map[string]bool{}
	for _, name := range dst.EnvOverrideNames {
		seen[name] = true
	}
	for _, name := range src.EnvOverrideNames {
		if !seen[name] {
			dst.EnvOverrideNames = append(dst.EnvOverrideNames, name)
			seen[name] = true
		}
	}
	sort.Strings(dst.EnvOverrideNames)
	// Indexes rather than pointers: appending to dst.Packages can move its
	// backing array, and a pointer taken before that would update a copy.
	byPath := map[string]int{}
	for i := range dst.Packages {
		byPath[dst.Packages[i].PackagePath] = i
	}
	for _, summary := range src.Packages {
		if index, ok := byPath[summary.PackagePath]; ok {
			existing := &dst.Packages[index]
			existing.FileCount += summary.FileCount
			existing.DirectiveCount += summary.DirectiveCount
			existing.PkgConfigCount += summary.PkgConfigCount
			existing.SysoCount += summary.SysoCount
			existing.SysoInvalidCount += summary.SysoInvalidCount
			existing.Loaded = existing.Loaded || summary.Loaded
			if existing.ModulePath == "" {
				existing.ModulePath = summary.ModulePath
			}
			existing.RiskyFlags = sortedUnique(append(existing.RiskyFlags, summary.RiskyFlags...))
			existing.RiskCategories = sortedUnique(append(existing.RiskCategories, summary.RiskCategories...))
			continue
		}
		dst.Packages = append(dst.Packages, summary)
		byPath[summary.PackagePath] = len(dst.Packages) - 1
	}
	sort.Slice(dst.Packages, func(i, j int) bool { return dst.Packages[i].PackagePath < dst.Packages[j].PackagePath })
	dst.PackageCount = len(dst.Packages)
	dst.FileCount += src.FileCount
	dst.DirectiveCount += src.DirectiveCount
	dst.PkgConfigCount += src.PkgConfigCount
	dst.SysoCount += src.SysoCount
	dst.SysoInvalidCount += src.SysoInvalidCount
	dst.UnloadedPackageCount = 0
	for _, summary := range dst.Packages {
		if !summary.Loaded {
			dst.UnloadedPackageCount++
		}
	}
	dst.RiskyFlags = sortedUnique(append(dst.RiskyFlags, src.RiskyFlags...))
	dst.RiskCategories = sortedUnique(append(dst.RiskCategories, src.RiskCategories...))
	dst.RiskyFlagCount = len(dst.RiskyFlags)
	// Call sites are keyed by package, path and position. A dependency that
	// two modules both load is walked twice, and its sites are kept once.
	dst.CallSites = appendUniqueBy(dst.CallSites, src.CallSites, func(site model.NativeCallSite) string { return site.ID })
	sort.Slice(dst.CallSites, func(i, j int) bool {
		a, b := dst.CallSites[i].Position, dst.CallSites[j].Position
		if a.Filename != b.Filename {
			return a.Filename < b.Filename
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Column < b.Column
	})
	dst.UntypedPointerCheckCount += src.UntypedPointerCheckCount
	dst.UnpinnedReachableCount += src.UnpinnedReachableCount
	dst.GocheckDisabled = dst.GocheckDisabled || src.GocheckDisabled
	dst.GocheckEnvDisabled = dst.GocheckEnvDisabled || src.GocheckEnvDisabled
	dst.GocheckFileDisabledCount += src.GocheckFileDisabledCount
	dst.Gocheck2Enabled = dst.Gocheck2Enabled || src.Gocheck2Enabled
	return dst
}

func mergeSupplyChainEvidence(dst *model.SupplyChainEvidence, src *model.SupplyChainEvidence) *model.SupplyChainEvidence {
	if src == nil {
		return dst
	}
	if dst == nil {
		copied := *src
		copied.Replaces = append([]model.GoModDirective{}, src.Replaces...)
		copied.Excludes = append([]model.GoModDirective{}, src.Excludes...)
		copied.Modules = append([]model.ModuleCompliance{}, src.Modules...)
		if src.Properties != nil {
			copied.Properties = map[string]string{}
			for key, value := range src.Properties {
				copied.Properties[key] = value
			}
		}
		return &copied
	}
	dst.GoDirectiveVersion = firstNonEmpty(dst.GoDirectiveVersion, src.GoDirectiveVersion)
	dst.ToolchainDirective = firstNonEmpty(dst.ToolchainDirective, src.ToolchainDirective)
	dst.GoWorkPresent = dst.GoWorkPresent || src.GoWorkPresent
	dst.VendorDirectoryPresent = dst.VendorDirectoryPresent || src.VendorDirectoryPresent
	dst.Replaces = appendUniqueGoModDirectives(dst.Replaces, src.Replaces)
	dst.Excludes = appendUniqueGoModDirectives(dst.Excludes, src.Excludes)
	dst.Modules = appendUniqueModuleCompliance(dst.Modules, src.Modules)
	dst.WorkspaceModuleCount = countWorkspaceModules(dst.Modules)
	dst.VendorModuleCount = countVendoredModules(dst.Modules)
	if dst.Properties == nil {
		dst.Properties = map[string]string{}
	}
	for key, value := range src.Properties {
		if _, ok := dst.Properties[key]; !ok {
			dst.Properties[key] = value
		}
	}
	return dst
}

func appendUniqueGoModDirectives(dst, src []model.GoModDirective) []model.GoModDirective {
	seen := map[string]bool{}
	for _, directive := range dst {
		seen[goModDirectiveKey(directive)] = true
	}
	for _, directive := range src {
		key := goModDirectiveKey(directive)
		if seen[key] {
			continue
		}
		seen[key] = true
		dst = append(dst, directive)
	}
	return dst
}

func goModDirectiveKey(d model.GoModDirective) string {
	return strings.Join([]string{d.Kind, d.ModulePath, d.Version, d.TargetModulePath, d.TargetVersion, d.Source}, "\x00")
}

func appendUniqueModuleCompliance(dst, src []model.ModuleCompliance) []model.ModuleCompliance {
	seen := map[string]bool{}
	for _, module := range dst {
		seen[moduleComplianceKey(module)] = true
	}
	for _, module := range src {
		key := moduleComplianceKey(module)
		if seen[key] {
			continue
		}
		seen[key] = true
		dst = append(dst, module)
	}
	return dst
}

func moduleComplianceKey(module model.ModuleCompliance) string {
	return strings.Join([]string{module.Path, module.Version, module.PURL}, "\x00")
}

func countWorkspaceModules(modules []model.ModuleCompliance) int {
	count := 0
	for _, module := range modules {
		if module.Main {
			count++
		}
	}
	return count
}

func countVendoredModules(modules []model.ModuleCompliance) int {
	count := 0
	for _, module := range modules {
		if module.Vendored {
			count++
		}
	}
	return count
}

// mergeCallGraphs adds one module's graph to another's. Function ids that name
// different versions of a function were told apart before the merge, see
// separateFunctionVersions.
func mergeCallGraphs(dst, src *model.CallGraph) {
	nodeID := func(n model.CallGraphNode) string { return n.ID }
	dst.Algorithm = joinUniqueSorted(dst.Algorithm, src.Algorithm)
	dst.Nodes = appendUniqueBy(dst.Nodes, src.Nodes, nodeID)
	dst.Edges = appendUniqueBy(dst.Edges, src.Edges, func(e model.CallGraphEdge) string { return e.ID })
	dst.LiteralNodes = appendUniqueBy(dst.LiteralNodes, src.LiteralNodes, nodeID)
	dst.LiteralEdges = appendUniqueBy(dst.LiteralEdges, src.LiteralEdges, func(e model.CallGraphEdge) string { return e.ID })
	sort.Slice(dst.LiteralNodes, func(i, j int) bool { return dst.LiteralNodes[i].ID < dst.LiteralNodes[j].ID })
	sort.Slice(dst.LiteralEdges, func(i, j int) bool { return dst.LiteralEdges[i].ID < dst.LiteralEdges[j].ID })
	dst.Roots = appendUniqueBy(dst.Roots, src.Roots, func(r model.CallGraphRoot) string { return r.ID })
	dst.Reachability = mergeReachability(dst.Reachability, src.Reachability)
	dst.Diagnostics = append(dst.Diagnostics, src.Diagnostics...)
	sort.Slice(dst.Nodes, func(i, j int) bool { return dst.Nodes[i].ID < dst.Nodes[j].ID })
	sort.Slice(dst.Edges, func(i, j int) bool { return dst.Edges[i].ID < dst.Edges[j].ID })
	sort.Slice(dst.Roots, func(i, j int) bool { return dst.Roots[i].ID < dst.Roots[j].ID })
	dst.Stats.NodeCount = len(dst.Nodes)
	dst.Stats.EdgeCount = len(dst.Edges)
}

// mergeReachability combines the verdicts of two modules: a node is reachable
// when the roots of either module reach it.
func mergeReachability(dst, src *model.ReachabilityInfo) *model.ReachabilityInfo {
	if src == nil {
		return dst
	}
	if dst == nil {
		return src
	}
	byID := map[string]int{}
	for i, node := range dst.Nodes {
		byID[node.NodeID] = i
	}
	for _, node := range src.Nodes {
		i, ok := byID[node.NodeID]
		if !ok {
			byID[node.NodeID] = len(dst.Nodes)
			dst.Nodes = append(dst.Nodes, node)
			continue
		}
		existing := &dst.Nodes[i]
		if node.ReachableFromRoots && (!existing.ReachableFromRoots || node.MinDepth < existing.MinDepth) {
			existing.MinDepth = node.MinDepth
		}
		existing.ReachableFromRoots = existing.ReachableFromRoots || node.ReachableFromRoots
		existing.RootIDs = unionSorted(existing.RootIDs, node.RootIDs)
	}
	sort.Slice(dst.Nodes, func(i, j int) bool { return dst.Nodes[i].NodeID < dst.Nodes[j].NodeID })
	dst.Paths = appendUniqueBy(dst.Paths, src.Paths, func(p model.WitnessPath) string {
		return p.Symbol + "\x00" + strings.Join(p.NodeIDs, "\x00")
	})
	sort.SliceStable(dst.Paths, func(i, j int) bool { return dst.Paths[i].Symbol < dst.Paths[j].Symbol })
	return dst
}

// appendUniqueBy appends the elements of src whose key dst does not hold yet.
func appendUniqueBy[T any](dst, src []T, key func(T) string) []T {
	seen := make(map[string]bool, len(dst))
	for _, value := range dst {
		seen[key(value)] = true
	}
	for _, value := range src {
		if k := key(value); !seen[k] {
			seen[k] = true
			dst = append(dst, value)
		}
	}
	return dst
}

func appendUniqueDataFlowNodes(dst, src []model.DataFlowNode) []model.DataFlowNode {
	seen := map[string]bool{}
	for _, node := range dst {
		seen[node.ID] = true
	}
	for _, node := range src {
		if !seen[node.ID] {
			seen[node.ID] = true
			dst = append(dst, node)
		}
	}
	return dst
}

func appendUniqueDataFlowEdges(dst, src []model.DataFlowEdge) []model.DataFlowEdge {
	seen := map[string]bool{}
	for _, edge := range dst {
		seen[edge.ID] = true
	}
	for _, edge := range src {
		if !seen[edge.ID] {
			seen[edge.ID] = true
			dst = append(dst, edge)
		}
	}
	return dst
}

// appendUniqueDataFlowSlices also keeps a verdict: a library module analysed
// on its own has none for a slice that a module with entry points does have.
func appendUniqueDataFlowSlices(dst, src []model.DataFlowSlice) []model.DataFlowSlice {
	seen := map[string]int{}
	for i, slice := range dst {
		seen[slice.ID] = i
	}
	for _, slice := range src {
		i, ok := seen[slice.ID]
		if !ok {
			seen[slice.ID] = len(dst)
			dst = append(dst, slice)
			continue
		}
		if verdict := slice.ReachableFromRoots; verdict != nil && (dst[i].ReachableFromRoots == nil || *verdict) {
			dst[i].ReachableFromRoots = verdict
		}
	}
	return dst
}

func appendUniqueDataFlowSummaries(dst, src []model.DataFlowMethodSummary) []model.DataFlowMethodSummary {
	seen := map[string]bool{}
	for _, summary := range dst {
		seen[summary.FunctionID] = true
	}
	for _, summary := range src {
		if !seen[summary.FunctionID] {
			seen[summary.FunctionID] = true
			dst = append(dst, summary)
		}
	}
	return dst
}
