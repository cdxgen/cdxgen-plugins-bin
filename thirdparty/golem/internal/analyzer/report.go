package analyzer

import (
	"fmt"
	"go/build"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/native"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/seam"
)

func Analyze(options Options) (*model.Report, error) {
	normalizePerformanceOptions(&options)
	runtimeLimits := applyRuntimeLimits(options)
	defer restoreRuntimeLimits(runtimeLimits)
	progress := newProgressLogger(options)
	if options.Dir == "" {
		options.Dir = "."
	}
	absDir, err := filepath.Abs(options.Dir)
	if err != nil {
		return nil, err
	}
	options.Dir = absDir
	if err := resolveBuildSettings(&options, absDir); err != nil {
		return nil, err
	}
	if len(options.Patterns) == 0 {
		options.Patterns = []string{"./..."}
	}
	if options.CallGraphMode == "" {
		options.CallGraphMode = "none"
	}
	options.CallGraphMode = strings.ToLower(strings.TrimSpace(options.CallGraphMode))
	if options.DataFlowMode == "" {
		options.DataFlowMode = "none"
	}
	options.DataFlowMode = strings.ToLower(strings.TrimSpace(options.DataFlowMode))
	if options.DataFlowCallGraphMode == "" {
		options.DataFlowCallGraphMode = "static"
	}
	options.DataFlowCallGraphMode = strings.ToLower(strings.TrimSpace(options.DataFlowCallGraphMode))
	if options.DataFlowMax <= 0 {
		options.DataFlowMax = 1000
	}
	if !options.NoRecurse {
		plan, err := planModules(options, absDir)
		if err != nil {
			return nil, err
		}
		if len(plan.modules) > 0 {
			return analyzeAcrossChildModules(options, plan, absDir, progress)
		}
		options.goWork = plan.goWork
		options.planDiagnostics = plan.diagnostics
	}
	progress.Logf("analysis starting dir=%s patterns=%s maxProcs=%d workers=%d memoryLimit=%s", options.Dir, strings.Join(options.Patterns, ","), runtime.GOMAXPROCS(0), dataFlowWorkerCount(options, 0), formatBytes(options.MemoryLimit))

	fset := token.NewFileSet()
	// The cgo decision the load runs with. An analyst who exported
	// CGO_ENABLED chose to let the analysed tree drive the host C compiler;
	// without that explicit choice the load pins CGO_ENABLED=0, because a
	// #cgo directive, .syso file or pkg-config line in any package of the
	// module graph can otherwise run the compiler with flags that package
	// chose (CVE-2026-97033 through CVE-2026-97043, fixed in go1.26.11 and
	// go1.27.4).
	cgoPinned := options.CgoEnabled
	if cgoPinned == "" {
		cgoPinned = cgoEnabledFor(os.Environ())
	}
	loadEnv, err := effectiveLoadEnv(options.Env, cgoPinned)
	if err != nil {
		return nil, err
	}
	if options.goWork != "" {
		loadEnv = withEnv(loadEnv, "GOWORK", options.goWork)
	}
	networkMode := NetworkModeDefault
	if options.Offline {
		networkMode = NetworkModeOffline
		loadEnv = OfflineEnv(absDir, loadEnv)
	}
	// The build shape the packages are LOADED for, from one `go env -json`
	// call under the same environment and directory the load uses. goos/goarch
	// in the report remain golem's own platform; these name the load target,
	// which differs whenever GOOS/GOARCH/GOEXPERIMENT were set for the
	// analysis. Probing before the load means an override the toolchain
	// rejects fails here, with the toolchain's message.
	target, targetErr := targetEnv(absDir, loadEnv)
	if targetErr != nil && len(options.Env) > 0 {
		return nil, fmt.Errorf("build-shape override %s rejected by the toolchain: %w", strings.Join(options.Env, " "), targetErr)
	}
	cfg := &packages.Config{
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedCompiledGoFiles |
			packages.NeedImports |
			packages.NeedDeps |
			packages.NeedTypes |
			packages.NeedSyntax |
			packages.NeedTypesInfo |
			packages.NeedTypesSizes |
			packages.NeedModule,
		Dir:   absDir,
		Fset:  fset,
		Tests: options.Tests,
		// nil when no override is set and the process environment already
		// states the cgo choice, which loads under the process environment —
		// the default every existing consumer relies on.
		Env: loadEnv,
	}

	progress.Memoryf("loading packages")
	pkgs, loadErr := loadPackages(cfg, options)
	progress.Memoryf("loaded %d package roots", len(pkgs))
	a := &Analyzer{
		fset:           fset,
		options:        options,
		packageByPath:  map[string]*packages.Package{},
		moduleByPath:   map[string]*model.Module{},
		rootModules:    map[string]*model.Module{},
		goroot:         loadGOROOT(target),
		gocache:        gocacheDir(target),
		modcache:       strings.TrimSpace(target.GOMODCACHE),
		standardByPath: map[string]bool{},
	}
	a.indexPackages(pkgs)
	// The cgo view of the analysis: the mode and toolchain the load ran with,
	// the environment overrides that widen the toolchain's flag checks, and
	// every file that imports "C" read textually, so the Go/C boundary stays
	// in the report whatever CGO_ENABLED was.
	cgoMode := cgoModeOf(cgoPinned == "0", target)
	toolchainVersion := strings.TrimSpace(target.GOVERSION)
	toolchainPatched := toolchainCarriesCgoFixes(toolchainVersion)
	envForOverrides := loadEnv
	if envForOverrides == nil {
		envForOverrides = os.Environ()
	}
	if cgoMode == "enabled" && !toolchainPatched {
		warnUnpatchedCgoToolchain(options, toolchainVersion)
	}
	collected := a.collectCgoEvidence(pkgs, absDir)
	cgoReport, cgoAttach := a.assembleCgoReport(collected, cgoMode, toolchainVersion, toolchainPatched, cgoEnvOverrideNames(envForOverrides))
	// The environment the load ran with, by name: a GODEBUG carrying
	// cgocheck=0 disables the runtime pointer check for the process, and
	// GOEXPERIMENT=cgocheck2 turns the stronger check on. Only the names and
	// the categories are reported, never the values.
	// The environment settings only count where cgo exists: a GODEBUG line
	// in an analysis with no Go/C crossing disables nothing, so the gate is
	// the same one the file scan applies per module.
	if cgoReport.FileCount > 0 {
		cgoReport.GocheckEnvDisabled = gocheckDisabledInEnv(envForOverrides)
		cgoReport.Gocheck2Enabled = gocheck2EnabledInEnv(target.GOEXPERIMENT, envForOverrides)
	}
	if cgoReport.GocheckEnvDisabled || cgoReport.GocheckFileDisabledCount > 0 {
		cgoReport.GocheckDisabled = true
	}
	if cgoReport.GocheckEnvDisabled {
		cgoReport.EnvOverrideNames = append(cgoReport.EnvOverrideNames, "GODEBUG")
	}
	cgoReport.RiskCategories = sortedUnique(append(cgoReport.RiskCategories, cgoReportCategories(cgoReport)...))
	a.cgoArtifacts = map[string]model.NativeArtifact{}
	for _, artifacts := range cgoAttach.artifactsByPackage {
		for _, artifact := range artifacts {
			a.cgoArtifacts[artifact.Path] = artifact
		}
	}

	report := &model.Report{
		Tool: model.ToolInfo{
			Name:        "golem",
			Version:     options.ToolVersion,
			Description: "Go Library Evidence Mapper: semantic Go source evidence and call graph analyzer",
		},
		Runtime: model.RuntimeInfo{
			GOOS:            runtime.GOOS,
			GOARCH:          runtime.GOARCH,
			GoVersion:       runtime.Version(),
			LanguageVersion: languageVersion(),
			Goroot:          build.Default.GOROOT,
			WorkingDir:      absDir,
			Patterns:        append([]string{}, options.Patterns...),
			BuildTags:       append([]string{}, options.BuildTags...),
			Tests:           options.Tests,
			GoExperiment:    target.GOEXPERIMENT,
			TargetGOOS:      target.GOOS,
			TargetGOARCH:    target.GOARCH,
			NetworkMode:     networkMode,
			ModFlag:         options.ModFlag,
			Overlay:         options.overlayName,
			BuildSettings:   hasBuildSettings(options),
			CgoEnabled:      cgoMode == "enabled",
		},
		Options: model.AnalysisOptions{
			Directory:                       absDir,
			NoRecurse:                       options.NoRecurse,
			IncludeAllFlows:                 options.IncludeAllFlows,
			Patterns:                        append([]string{}, options.Patterns...),
			BuildTags:                       append([]string{}, options.BuildTags...),
			Tests:                           options.Tests,
			IncludeStdlib:                   options.IncludeStdlib,
			IncludeLocal:                    options.IncludeLocal,
			CallGraphMode:                   options.CallGraphMode,
			DataFlowMode:                    options.DataFlowMode,
			DataFlowCallGraphMode:           options.DataFlowCallGraphMode,
			DataFlowPacks:                   append([]string{}, options.DataFlowPacks...),
			DataFlowWorkers:                 dataFlowWorkerCount(options, 0),
			DataFlowLargeRepoFunctions:      dataFlowLargeRepoFunctions(options),
			DataFlowMaxFunctionInstructions: dataFlowMaxFunctionInstructions(options),
			DataFlowMaxTraceNodes:           dataFlowMaxTraceNodes(options),
			DataFlowMaxTraceEdges:           dataFlowMaxTraceEdges(options),
			DataFlowSkipGenerated:           options.DataFlowSkipGenerated,
			DataFlowSkipTests:               options.DataFlowSkipTests,
			MaxProcs:                        runtime.GOMAXPROCS(0),
			MemoryLimitBytes:                options.MemoryLimit,
			IncludeSSA:                      options.IncludeSSA,
			IncludeSources:                  options.IncludeSources,
		},
		Cgo:            cgoReport,
		LoadFailure:    loadFailure(pkgs, loadErr),
		LoadIncomplete: !a.loadAnswered(pkgs, loadErr) || len(options.planDiagnostics) > 0,
		LoadedPackages: map[string]bool{},
	}
	for path := range a.packageByPath {
		report.LoadedPackages[path] = true
	}
	if cgoMode != "enabled" {
		imports, complete := a.cgoOnlyImports(absDir, loadEnv, options)
		report.Runtime.CgoOnlyImports = imports
		report.LoadIncomplete = report.LoadIncomplete || !complete
	}
	report.Diagnostics = append(report.Diagnostics, options.planDiagnostics...)
	if loadErr != nil {
		report.Diagnostics = append(report.Diagnostics, model.Diagnostic{Kind: "load", Message: loadErr.Error()})
	}
	if options.Offline {
		report.Diagnostics = append(report.Diagnostics, missingModuleDiagnostics(absDir, loadEnv, options.overlay, pkgs, loadErr)...)
	}
	// The crypto evidence proves argument values on the SSA form, so it is
	// built before the packages are read when a package needs that.
	var ssaCtx *ssaContext
	proveValues, proveOrder := needsCryptoValues(pkgs), assignsTLSFields(pkgs)
	if proveValues || proveOrder {
		ssaCtx = a.buildSSA(pkgs, progress)
	}
	if proveValues {
		a.values = newValueResolver(a, ssaCtx)
	}
	// A hash that hmac.New takes from a variable or parameter needs the SSA
	// form too. It is kept apart so that the rest of the report is built as
	// it would be without it.
	var hashCtx *ssaContext
	if ssaCtx == nil && followsHashArgument(pkgs) {
		hashCtx = a.buildSSA(pkgs, progress)
		a.values = newValueResolver(a, hashCtx)
	}
	if proveOrder {
		a.deadTLSWrites = overwrittenTLSWrites(ssaCtx, pkgs)
	}
	for _, pkg := range pkgs {
		pe := a.packageEvidence(pkg)
		// The directives and signals read textually from files that import
		// "C" join the package the loader returned; the loader's own pass
		// never saw those files when cgo was off.
		pe.BuildDirectives = append(pe.BuildDirectives, cgoAttach.directivesByPackage[pkg.PkgPath]...)
		pe.SecuritySignals = append(pe.SecuritySignals, cgoAttach.signalsByPackage[pkg.PkgPath]...)
		delete(cgoAttach.directivesByPackage, pkg.PkgPath)
		delete(cgoAttach.signalsByPackage, pkg.PkgPath)
		ef := a.endpointFactsForPackage(pkg)
		report.Packages = append(report.Packages, pe)
		report.Imports = append(report.Imports, pe.Imports...)
		report.Declarations = append(report.Declarations, pe.Declarations...)
		report.Usages = append(report.Usages, pe.Usages...)
		report.BuildDirectives = append(report.BuildDirectives, pe.BuildDirectives...)
		report.NativeArtifacts = append(report.NativeArtifacts, pe.NativeArtifacts...)
		report.APIEndpoints = append(report.APIEndpoints, ef.endpoints...)
		report.ExternalURLs = append(report.ExternalURLs, ef.urls...)
		report.SecuritySignals = append(report.SecuritySignals, pe.SecuritySignals...)
		report.Crypto = mergeCryptoEvidence(report.Crypto, pe.Crypto)
		report.Diagnostics = append(report.Diagnostics, pe.Diagnostics...)
		report.Files = append(report.Files, a.fileEvidence(pkg, pe)...)
	}
	// Packages seen only textually (cgo off, or a load the toolchain refused)
	// still report their directives, signals and native artifacts, attached to
	// file evidence rather than to a package entry the loader never produced.
	for pkgPath, directives := range cgoAttach.directivesByPackage {
		if len(directives) == 0 && len(cgoAttach.signalsByPackage[pkgPath]) == 0 {
			continue
		}
		report.BuildDirectives = append(report.BuildDirectives, directives...)
		report.SecuritySignals = append(report.SecuritySignals, cgoAttach.signalsByPackage[pkgPath]...)
		byFile := map[string]*model.FileEvidence{}
		for _, directive := range directives {
			file := a.ensureTextualFile(byFile, directive.Range.Start.Filename, pkgPath)
			file.BuildDirectives = append(file.BuildDirectives, directive)
		}
		for _, signal := range cgoAttach.signalsByPackage[pkgPath] {
			file := a.ensureTextualFile(byFile, signal.Range.Start.Filename, pkgPath)
			file.SecuritySignals = append(file.SecuritySignals, signal)
		}
		for _, file := range byFile {
			report.Files = append(report.Files, *file)
		}
	}
	for pkgPath, artifacts := range cgoAttach.artifactsByPackage {
		for _, artifact := range artifacts {
			if a.packageByPath[pkgPath] != nil {
				// The package's own artifact scan already listed the file;
				// only its classification is new.
				continue
			}
			artifact.PackageID = pkgPath
			report.NativeArtifacts = append(report.NativeArtifacts, artifact)
		}
	}
	report.APIEndpoints = dedupeEndpoints(report.APIEndpoints)
	report.ExternalURLs = dedupeExternalURLs(report.ExternalURLs)
	report.Services = servicesFromEndpointFacts(report.APIEndpoints, report.ExternalURLs)
	report.RootModules = sortedModules(a.rootModules)
	report.Modules = sortedModules(a.moduleByPath)
	a.applyCryptoGodebugSettings(report)
	report.SupplyChain = a.supplyChainEvidence(report.Modules)
	report.Diagnostics = append(report.Diagnostics, languageVersionDiagnostics(report.Modules)...)
	if ssaCtx == nil && (options.CallGraphMode != "none" || options.DataFlowMode != "none") {
		if ssaCtx = hashCtx; ssaCtx == nil {
			ssaCtx = a.buildSSA(pkgs, progress)
		}
	}
	// Native boundary records and build-shape diagnostics. Both are derived
	// from source and from what the loader reported; no compiler is invoked.
	var program *ssa.Program
	if ssaCtx != nil {
		program = ssaCtx.program
	}
	a.native = native.NewAnalyzer(a.fset, pkgs, program, a.packageByPath)
	report.NativeBoundary = a.native.RecognizeBoundary()
	if ssaCtx != nil && len(report.APIEndpoints) > 0 {
		resolver := a.values
		if resolver == nil {
			resolver = newValueResolver(a, ssaCtx)
		}
		a.resolveHandlers(report.APIEndpoints, resolver)
		report.Services = servicesFromEndpointFacts(report.APIEndpoints, report.ExternalURLs)
	}
	report.BuildShapeDeltas = native.BuildShapeCheck(absDir, pkgs, options.overlay)
	if options.CallGraphMode != "none" {
		progress.Memoryf("building call graph mode=%s", options.CallGraphMode)
		report.CallGraph = a.buildCallGraph(ssaCtx)
		a.appendLiteralCalls(report.CallGraph, ssaCtx)
		progress.Memoryf("built call graph")
	}
	if options.DataFlowMode != "none" {
		report.DataFlow = a.buildDataFlow(pkgs, ssaCtx, progress)
	}
	// Runs before applyReportView: the verdict must reflect the full graph,
	// not the view, and the view may prune the reachability entries it joins
	// against.
	a.annotateDataFlowReachability(report, ssaCtx)
	if options.MemorySafety {
		findings, diagnostic := a.memorySafetyFindings(pkgs, absDir)
		report.MemorySafetyFindings = findings
		if diagnostic != "" {
			report.Diagnostics = append(report.Diagnostics, model.Diagnostic{Kind: "memsafe", Message: diagnostic})
		}
	}
	// Without a package there is no build to say a module is absent from.
	report.Runtime.ModulesComplete = !report.LoadIncomplete && len(report.Packages) > 0
	applyReportView(report, options)
	a.populateStats(report)
	sortReport(report)
	progress.Memoryf("analysis complete")
	return report, nil
}

// loadFailure returns the first cause when the load produced no package at all
// because it failed. A load that matched nothing, and a package that loaded
// with errors but has files, are not failures.
func loadFailure(pkgs []*packages.Package, loadErr error) string {
	cause := ""
	if loadErr != nil {
		cause = loadErr.Error()
	}
	for _, pkg := range pkgs {
		if len(pkg.GoFiles)+len(pkg.CompiledGoFiles)+len(pkg.OtherFiles)+len(pkg.IgnoredFiles)+len(pkg.Syntax) > 0 {
			return ""
		}
		if cause == "" && len(pkg.Errors) > 0 {
			cause = pkg.Errors[0].Msg
		}
	}
	return cause
}

func (a *Analyzer) indexPackages(pkgs []*packages.Package) {
	seen := map[string]bool{}
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		if pkg == nil || seen[pkg.ID] {
			return
		}
		seen[pkg.ID] = true
		if pkg.PkgPath != "" {
			a.packageByPath[pkg.PkgPath] = pkg
			a.standardByPath[pkg.PkgPath] = seam.IsStandardLibraryPackage(pkg, a.goroot)
		}
		if pkg.Module != nil {
			mod := convertModule(pkg.Module)
			a.moduleByPath[moduleKey(mod)] = mod
			if pkg.Module.Main {
				a.rootModules[moduleKey(mod)] = mod
			}
		}
	})
}

func (a *Analyzer) populateStats(report *model.Report) {
	report.Stats.PackageCount = len(report.Packages)
	report.Stats.ModuleCount = len(report.Modules)
	report.Stats.FileCount = len(report.Files)
	for _, file := range report.Files {
		if file.Generated {
			report.Stats.GeneratedFileCount++
		}
	}
	report.Stats.ImportCount = len(report.Imports)
	report.Stats.DeclarationCount = len(report.Declarations)
	report.Stats.UsageCount = len(report.Usages)
	for _, usage := range report.Usages {
		switch usage.UsageScope {
		case "test":
			report.Stats.TestUsageCount++
		case "benchmark":
			report.Stats.BenchmarkUsageCount++
		case "fuzz":
			report.Stats.FuzzUsageCount++
		case "example":
			report.Stats.ExampleUsageCount++
		default:
			report.Stats.RuntimeUsageCount++
		}
	}
	report.Stats.BuildDirectiveCount = len(report.BuildDirectives)
	report.Stats.NativeArtifactCount = len(report.NativeArtifacts)
	report.Stats.NativeBoundaryCount = len(report.NativeBoundary)
	report.Stats.BuildShapeDeltaCount = len(report.BuildShapeDeltas)
	report.Stats.APIEndpointCount = len(report.APIEndpoints)
	report.Stats.ExternalURLCount = len(report.ExternalURLs)
	report.Stats.ServiceCount = len(report.Services)
	report.Stats.SecuritySignalCount = len(report.SecuritySignals)
	if report.Crypto != nil {
		report.Stats.CryptoLibraryCount = len(report.Crypto.Libraries)
		report.Stats.CryptoAssetCount = len(report.Crypto.Assets)
		report.Stats.CryptoOperationCount = len(report.Crypto.Operations)
		report.Stats.CryptoMaterialCount = len(report.Crypto.Materials)
		report.Stats.CryptoProtocolCount = len(report.Crypto.Protocols)
		report.Stats.CryptoFindingCount = len(report.Crypto.Findings)
	}
	if report.DataFlow != nil {
		report.Stats.DataFlowSourceCount = report.DataFlow.Stats.SourceCount
		report.Stats.DataFlowSinkCount = report.DataFlow.Stats.SinkCount
		report.Stats.DataFlowSliceCount = report.DataFlow.Stats.SliceCount
	}
	if report.SupplyChain != nil {
		report.Stats.GoModReplaceCount = len(report.SupplyChain.Replaces)
		report.Stats.GoModExcludeCount = len(report.SupplyChain.Excludes)
		report.Stats.VendorModuleCount = report.SupplyChain.VendorModuleCount
		report.Stats.WorkspaceModuleCount = report.SupplyChain.WorkspaceModuleCount
		for _, module := range report.SupplyChain.Modules {
			if module.PrivateModuleCandidate {
				report.Stats.PrivateModuleHintCount++
			}
			if len(module.LicenseFiles) > 0 {
				report.Stats.LicenseFileModuleCount++
			}
		}
	}
	if report.Cgo != nil {
		report.Stats.CgoPackageCount = report.Cgo.PackageCount
		report.Stats.CgoDirectiveCount = report.Cgo.DirectiveCount
		report.Stats.CgoRiskyFlagCount = report.Cgo.RiskyFlagCount
		report.Stats.CgoUnloadedPackageCount = report.Cgo.UnloadedPackageCount
	}
	report.Stats.MemorySafetyFindingCount = len(report.MemorySafetyFindings)
	report.Stats.DiagnosticCount = len(report.Diagnostics)
	if report.CallGraph != nil {
		report.Stats.DiagnosticCount += len(report.CallGraph.Diagnostics)
	}
	if report.DataFlow != nil {
		report.Stats.DiagnosticCount += len(report.DataFlow.Diagnostics)
	}
}

func sortReport(report *model.Report) {
	sort.Slice(report.Packages, func(i, j int) bool { return report.Packages[i].ID < report.Packages[j].ID })
	sort.Slice(report.Files, func(i, j int) bool { return report.Files[i].Path < report.Files[j].Path })
	sort.Slice(report.Imports, func(i, j int) bool {
		left := report.Imports[i].Path + report.Imports[i].Range.Start.Filename
		right := report.Imports[j].Path + report.Imports[j].Range.Start.Filename
		return left < right
	})
	sort.Slice(report.Declarations, func(i, j int) bool { return report.Declarations[i].ID < report.Declarations[j].ID })
	sort.Slice(report.Usages, func(i, j int) bool { return report.Usages[i].ID < report.Usages[j].ID })
	sort.Slice(report.BuildDirectives, func(i, j int) bool {
		return report.BuildDirectives[i].Range.Start.Filename+report.BuildDirectives[i].Kind < report.BuildDirectives[j].Range.Start.Filename+report.BuildDirectives[j].Kind
	})
	sort.Slice(report.NativeArtifacts, func(i, j int) bool { return report.NativeArtifacts[i].Path < report.NativeArtifacts[j].Path })
	sort.Slice(report.APIEndpoints, func(i, j int) bool { return report.APIEndpoints[i].ID < report.APIEndpoints[j].ID })
	sort.Slice(report.ExternalURLs, func(i, j int) bool { return report.ExternalURLs[i].ID < report.ExternalURLs[j].ID })
	sort.Slice(report.Services, func(i, j int) bool { return report.Services[i].ID < report.Services[j].ID })
	sort.Slice(report.SecuritySignals, func(i, j int) bool { return report.SecuritySignals[i].ID < report.SecuritySignals[j].ID })
	sortMemorySafetyFindings(report.MemorySafetyFindings)
	sortCryptoEvidence(report.Crypto)
	sortDataFlowEvidence(report.DataFlow)
}

// sortMemorySafetyFindings orders the findings by file, line, column, rule id
// and fingerprint, the order the shared SARIF layout renders them in.
func sortMemorySafetyFindings(findings []model.MemorySafetyFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		left, right := findings[i], findings[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Column != right.Column {
			return left.Column < right.Column
		}
		if left.RuleID != right.RuleID {
			return left.RuleID < right.RuleID
		}
		return left.Fingerprint < right.Fingerprint
	})
}

// dedupeMemorySafetyFindings collapses findings that name the same rule, site
// and fingerprint, which the branch merges of the inventory can produce.
func dedupeMemorySafetyFindings(findings []model.MemorySafetyFinding) []model.MemorySafetyFinding {
	seen := map[string]bool{}
	out := make([]model.MemorySafetyFinding, 0, len(findings))
	for _, finding := range findings {
		key := finding.DedupKey()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, finding)
	}
	return out
}
