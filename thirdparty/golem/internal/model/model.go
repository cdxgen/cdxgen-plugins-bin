package model

type Position struct {
	Filename string `json:"filename,omitempty"`
	Offset   int    `json:"offset,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
}
type Range struct {
	Start Position `json:"start"`
	End   Position `json:"end"`
}
type ToolInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
}
type RuntimeInfo struct {
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	GoVersion string `json:"goVersion"`
	// LanguageVersion is the newest Go language version this build can
	// type-check, which is set by the toolchain that compiled golem and not by
	// the go command on PATH. A module declaring a newer `go` directive is not
	// analysed correctly, so the ceiling belongs in the report.
	LanguageVersion string   `json:"languageVersion,omitempty"`
	Goroot          string   `json:"goroot,omitempty"`
	WorkingDir      string   `json:"workingDir,omitempty"`
	Patterns        []string `json:"patterns,omitempty"`
	BuildTags       []string `json:"buildTags,omitempty"`
	Tests           bool     `json:"tests"`
	// The build shape the packages were loaded for, resolved with one
	// `go env -json` call under the load environment. goos/goarch above are
	// golem's OWN platform and keep that documented meaning; these three name
	// the target the analysis actually saw, which differs whenever GOOS,
	// GOARCH or GOEXPERIMENT were set for the load (--goexperiment,
	// Options.Env, or the analyst's environment).
	GoExperiment string `json:"goExperiment,omitempty"`
	TargetGOOS   string `json:"targetGoos,omitempty"`
	TargetGOARCH string `json:"targetGoarch,omitempty"`
	// NetworkMode is "offline" when the load ran with --offline and "default"
	// when it used the go settings of the environment.
	NetworkMode string `json:"networkMode,omitempty"`
	// ModFlag is the value of --mod.
	ModFlag string `json:"modFlag,omitempty"`
	// Overlay names the --overlay file: its path relative to the analysis
	// directory when it lies inside, and its base name otherwise. The report
	// describes the replaced content of an overlaid file under the path that
	// was replaced, so line numbers may not match the file on disk.
	Overlay string `json:"overlay,omitempty"`
	// BuildSettings is true when --overlay, --mod, --tags or --goexperiment
	// was given.
	BuildSettings bool `json:"buildSettings,omitempty"`
	// ModulesComplete is true when every load was answered without an error,
	// a missing module or a package that could not be loaded. A module that is
	// absent from the report's modules is then not in the analysed build. When
	// it is false, the absence of a module says nothing.
	ModulesComplete bool `json:"modulesComplete"`
	// CgoEnabled is the CGO_ENABLED the packages were loaded with.
	CgoEnabled bool `json:"cgoEnabled"`
	// CgoOnlyImports lists, for a load without cgo, the packages outside the
	// standard library that the same build contains when cgo is on, and that
	// are not loaded.
	CgoOnlyImports []string `json:"cgoOnlyImports,omitempty"`
}
type AnalysisOptions struct {
	Directory                       string   `json:"directory"`
	NoRecurse                       bool     `json:"noRecurse"`
	IncludeAllFlows                 bool     `json:"includeAllFlows"`
	Patterns                        []string `json:"patterns"`
	BuildTags                       []string `json:"buildTags,omitempty"`
	Tests                           bool     `json:"tests"`
	IncludeStdlib                   bool     `json:"includeStdlib"`
	IncludeLocal                    bool     `json:"includeLocal"`
	CallGraphMode                   string   `json:"callGraphMode"`
	Roots                           []string `json:"roots,omitempty"`
	DataFlowMode                    string   `json:"dataFlowMode,omitempty"`
	DataFlowCallGraphMode           string   `json:"dataFlowCallGraphMode,omitempty"`
	DataFlowPacks                   []string `json:"dataFlowPacks,omitempty"`
	DataFlowWorkers                 int      `json:"dataFlowWorkers,omitempty"`
	DataFlowLargeRepoFunctions      int      `json:"dataFlowLargeRepoFunctions,omitempty"`
	DataFlowMaxFunctionInstructions int      `json:"dataFlowMaxFunctionInstructions,omitempty"`
	DataFlowMaxTraceNodes           int      `json:"dataFlowMaxTraceNodes,omitempty"`
	DataFlowMaxTraceEdges           int      `json:"dataFlowMaxTraceEdges,omitempty"`
	DataFlowSkipGenerated           bool     `json:"dataFlowSkipGenerated,omitempty"`
	DataFlowSkipTests               bool     `json:"dataFlowSkipTests,omitempty"`
	DependencyDetail                string   `json:"dependencyDetail,omitempty"`
	MaxProcs                        int      `json:"maxProcs,omitempty"`
	MemoryLimitBytes                int64    `json:"memoryLimitBytes,omitempty"`
	IncludeSSA                      bool     `json:"includeSsa"`
	IncludeSources                  bool     `json:"includeSources"`
}
type Diagnostic struct {
	PackageID string   `json:"packageId,omitempty"`
	Position  Position `json:"position,omitempty"`
	Message   string   `json:"message"`
	Kind      string   `json:"kind,omitempty"`
}
type Module struct {
	Path      string  `json:"path,omitempty"`
	Version   string  `json:"version,omitempty"`
	Dir       string  `json:"dir,omitempty"`
	GoMod     string  `json:"goMod,omitempty"`
	GoVersion string  `json:"goVersion,omitempty"`
	Main      bool    `json:"main,omitempty"`
	PURL      string  `json:"purl,omitempty"`
	Replace   *Module `json:"replace,omitempty"`
}
type FileEvidence struct {
	Path            string            `json:"path"`
	PackageName     string            `json:"packageName,omitempty"`
	PackagePath     string            `json:"packagePath,omitempty"`
	Role            string            `json:"role,omitempty"`
	TestFile        bool              `json:"testFile,omitempty"`
	Compiled        bool              `json:"compiled"`
	Generated       bool              `json:"generated"`
	GeneratedBy     string            `json:"generatedBy,omitempty"`
	IgnoredReason   string            `json:"ignoredReason,omitempty"`
	Imports         []ImportUsage     `json:"imports,omitempty"`
	Declarations    []Declaration     `json:"declarations,omitempty"`
	Usages          []LibraryUsage    `json:"usages,omitempty"`
	BuildDirectives []BuildDirective  `json:"buildDirectives,omitempty"`
	SecuritySignals []SecuritySignal  `json:"securitySignals,omitempty"`
	Crypto          *CryptoEvidence   `json:"crypto,omitempty"`
	Properties      map[string]string `json:"properties,omitempty"`
}
type BuildDirective struct {
	Kind      string   `json:"kind"`
	Text      string   `json:"text,omitempty"`
	Command   string   `json:"command,omitempty"`
	Arguments []string `json:"arguments,omitempty"`
	Target    string   `json:"target,omitempty"`
	Patterns  []string `json:"patterns,omitempty"`
	// The four fields below carry the cgo kinds. A #cgo line never appears as
	// Text: the raw value can hold paths and values that must not reach a
	// report, so the directive names the variable, the build constraint that
	// scopes it, the flag NAMES and the risk categories instead.
	Variable   string            `json:"variable,omitempty"`
	Constraint string            `json:"constraint,omitempty"`
	Flags      []string          `json:"flags,omitempty"`
	Categories []string          `json:"categories,omitempty"`
	Range      Range             `json:"range"`
	Properties map[string]string `json:"properties,omitempty"`
}
type NativeArtifact struct {
	Path       string            `json:"path"`
	Kind       string            `json:"kind"`
	Extension  string            `json:"extension,omitempty"`
	PackageID  string            `json:"packageId,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

// NativeCall describes a cgo binding point between Go and C.
type NativeCall struct {
	ID             string               `json:"id"`
	GoSymbol       string               `json:"goSymbol"`
	CSymbol        string               `json:"cSymbol,omitempty"`
	Direction      string               `json:"direction"`
	HeaderFile     string               `json:"headerFile,omitempty"`
	Libraries      []string             `json:"libraries,omitempty"`
	ArgumentRoles  []NativeArgumentRole `json:"argumentRoles,omitempty"`
	Position       Position             `json:"position,omitempty"`
	Confidence     string               `json:"confidence,omitempty"`
	Evidence       []string             `json:"evidence,omitempty"`
	PackagePath    string               `json:"packagePath,omitempty"`
	GoFunctionID   string               `json:"goFunctionId,omitempty"`
	GoFunctionName string               `json:"goFunctionName,omitempty"`
	Properties     map[string]string    `json:"properties,omitempty"`
}

// NativeArgumentRole describes the role of an argument in a native call.
type NativeArgumentRole struct {
	Index    int    `json:"index"`
	Role     string `json:"role,omitempty"`
	Type     string `json:"type,omitempty"`
	Variadic bool   `json:"variadic,omitempty"`
}

// NativeCallSite describes one C.f(...) call site the cgo pointer-check
// analysis walked. NativeCall and NativeArgumentRole stay declaration-level:
// they describe the wrapper cgo generates once per C symbol, while this record
// is per call site, because the pointer check and the memory ownership are
// decided per argument at each crossing.
type NativeCallSite struct {
	ID          string               `json:"id"`
	PackagePath string               `json:"packagePath,omitempty"`
	Symbol      string               `json:"symbol,omitempty"`
	Position    Position             `json:"position,omitempty"`
	Confidence  string               `json:"confidence,omitempty"`
	Arguments   []NativeCallArgument `json:"arguments,omitempty"`
}

// NativeCallArgument is one argument of a call site, with the way cgo's
// pointer check sees it and where the memory behind it lives. Shape is the
// classification rewriteCall makes: "addr", "index" and "slice" bound the
// runtime check to that field, element or slice; "untyped" means the argument
// is checked with no type information; "unchecked" means cgo emits no check
// (a nil argument or an unsafe.StringData result). Owner says whose memory
// the argument points into: "go" for Go memory the runtime will scan, "c" for
// memory a C call returned, "unknown" when the read cannot tell. Position is
// the argument expression's own position, which lets a consumer join the
// records with the source line and lets golem join the textual view with the
// checks cgo emitted.
type NativeCallArgument struct {
	Index    int       `json:"index"`
	Shape    string    `json:"shape"`
	Owner    string    `json:"owner,omitempty"`
	Pinned   bool      `json:"pinned,omitempty"`
	Position *Position `json:"position,omitempty"`
}

// BuildShapeDelta records a file that exists on disk but was excluded by build
// constraints or configuration.
type BuildShapeDelta struct {
	Path       string `json:"path"`
	Reason     string `json:"reason,omitempty"`
	Constraint string `json:"constraint,omitempty"`
}

type APIEndpoint struct {
	ID              string              `json:"id"`
	Kind            string              `json:"kind"`
	Framework       string              `json:"framework,omitempty"`
	Method          string              `json:"method,omitempty"`
	Path            string              `json:"path,omitempty"`
	Host            string              `json:"host,omitempty"`
	Scheme          string              `json:"scheme,omitempty"`
	URL             string              `json:"url,omitempty"`
	Handler         string              `json:"handler,omitempty"`
	PackagePath     string              `json:"packagePath,omitempty"`
	UsageScope      string              `json:"usageScope,omitempty"`
	Range           Range               `json:"range"`
	Parameters      []EndpointParameter `json:"parameters,omitempty"`
	RequestBodyType string              `json:"requestBodyType,omitempty"`
	ResponseType    string              `json:"responseType,omitempty"`
	Properties      map[string]string   `json:"properties,omitempty"`
	// HandlerFunctions names the functions the registered handler values
	// run, as the call graph names its nodes.
	HandlerFunctions []string `json:"handlerFunctions,omitempty"`
	// Authentication holds the requirements this route DECLARES, in the
	// same vocabulary kosi emits (`middleware(RequireAuth)`, `role(admin)`),
	// so a consumer needs one code path rather than one per engine.
	//
	// The field is omitted when nothing was found, and an absent or empty
	// value means "nothing declared" — never "anonymous". A route may sit
	// behind a filter golem does not model, so only a positive finding of
	// an anonymity marker could justify calling a route open, and golem
	// emits no such marker today.
	Authentication []string `json:"authentication,omitempty"`
	// AuthenticationSource names WHERE the requirement was found
	// (`gin-group`, `echo-route`, `chi-use+route`), so a rendered tier can
	// name its evidence instead of asserting a verdict.
	AuthenticationSource string `json:"authenticationSource,omitempty"`
}

// EndpointParameter describes one path or query parameter an HTTP handler
// reads through a recognized framework helper. TypeName is the Go type the
// handler binds the value to — "string" for every helper-based extractor
// today. Extraction is best-effort; parameters a handler reads through
// unrecognized helpers are simply absent.
type EndpointParameter struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	TypeName string `json:"typeName,omitempty"`
}
type ExternalURL struct {
	ID          string            `json:"id"`
	URL         string            `json:"url"`
	Scheme      string            `json:"scheme,omitempty"`
	Host        string            `json:"host,omitempty"`
	Path        string            `json:"path,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	UsageScope  string            `json:"usageScope,omitempty"`
	Range       Range             `json:"range"`
	Properties  map[string]string `json:"properties,omitempty"`
}
type ServiceEndpoint struct {
	EndpointID string            `json:"endpointId,omitempty"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	URL        string            `json:"url,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}
type ServiceEvidence struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	Host        string            `json:"host,omitempty"`
	Scheme      string            `json:"scheme,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	Endpoints   []ServiceEndpoint `json:"endpoints,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}
type SecuritySignal struct {
	ID             string            `json:"id"`
	Category       string            `json:"category"`
	Severity       string            `json:"severity,omitempty"`
	Confidence     string            `json:"confidence,omitempty"`
	UsageScope     string            `json:"usageScope,omitempty"`
	PackagePath    string            `json:"packagePath,omitempty"`
	Symbol         string            `json:"symbol,omitempty"`
	Description    string            `json:"description,omitempty"`
	Recommendation string            `json:"recommendation,omitempty"`
	Range          Range             `json:"range"`
	Properties     map[string]string `json:"properties,omitempty"`
}

// AlgorithmArgument states how the algorithm of one use in code was chosen:
// literal, constant, configuration, parameter or conditional. The key is the
// name of the setting a configuration value is read from. Both are absent
// when neither can be shown.
type AlgorithmArgument struct {
	AlgorithmArgumentKind string `json:"algorithmArgumentKind,omitempty"`
	AlgorithmArgumentKey  string `json:"algorithmArgumentKey,omitempty"`
}

type CryptoLibrary struct {
	ID          string            `json:"id"`
	Path        string            `json:"path"`
	Family      string            `json:"family,omitempty"`
	Standard    bool              `json:"standard"`
	UsageScope  string            `json:"usageScope,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	Range       Range             `json:"range"`
	Properties  map[string]string `json:"properties,omitempty"`
}
type CryptoAsset struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	AssetType   string            `json:"assetType"`
	Primitive   string            `json:"primitive,omitempty"`
	Strength    string            `json:"strength,omitempty"`
	Standard    string            `json:"standard,omitempty"`
	OID         string            `json:"oid,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	Symbol      string            `json:"symbol,omitempty"`
	Function    string            `json:"function,omitempty"`
	UsageScope  string            `json:"usageScope,omitempty"`
	Range       Range             `json:"range"`
	Properties  map[string]string `json:"properties,omitempty"`
	AlgorithmArgument
}
type CryptoOperation struct {
	ID            string            `json:"id"`
	OperationType string            `json:"operationType"`
	Algorithm     string            `json:"algorithm,omitempty"`
	AssetID       string            `json:"assetId,omitempty"`
	PackagePath   string            `json:"packagePath,omitempty"`
	Symbol        string            `json:"symbol,omitempty"`
	Function      string            `json:"function,omitempty"`
	UsageScope    string            `json:"usageScope,omitempty"`
	Range         Range             `json:"range"`
	Properties    map[string]string `json:"properties,omitempty"`
	AlgorithmArgument
}
type CryptoMaterial struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"`
	Name        string            `json:"name,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	Symbol      string            `json:"symbol,omitempty"`
	UsageScope  string            `json:"usageScope,omitempty"`
	Range       Range             `json:"range"`
	Properties  map[string]string `json:"properties,omitempty"`
	AlgorithmArgument
}
type CryptoProtocol struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	Version     string            `json:"version,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	Symbol      string            `json:"symbol,omitempty"`
	UsageScope  string            `json:"usageScope,omitempty"`
	Range       Range             `json:"range"`
	Properties  map[string]string `json:"properties,omitempty"`
	AlgorithmArgument
}
type CryptoFinding struct {
	ID             string            `json:"id"`
	RuleID         string            `json:"ruleId"`
	Severity       string            `json:"severity,omitempty"`
	Confidence     string            `json:"confidence,omitempty"`
	Summary        string            `json:"summary"`
	Recommendation string            `json:"recommendation,omitempty"`
	PackagePath    string            `json:"packagePath,omitempty"`
	UsageScope     string            `json:"usageScope,omitempty"`
	AssetID        string            `json:"assetId,omitempty"`
	OperationID    string            `json:"operationId,omitempty"`
	MaterialID     string            `json:"materialId,omitempty"`
	Range          Range             `json:"range"`
	Properties     map[string]string `json:"properties,omitempty"`
	AlgorithmArgument
}
type CryptoEvidence struct {
	Libraries  []CryptoLibrary   `json:"libraries,omitempty"`
	Assets     []CryptoAsset     `json:"assets,omitempty"`
	Operations []CryptoOperation `json:"operations,omitempty"`
	Materials  []CryptoMaterial  `json:"materials,omitempty"`
	Protocols  []CryptoProtocol  `json:"protocols,omitempty"`
	Findings   []CryptoFinding   `json:"findings,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}
type ImportUsage struct {
	Path           string  `json:"path"`
	Name           string  `json:"name,omitempty"`
	AliasKind      string  `json:"aliasKind,omitempty"`
	UsageScope     string  `json:"usageScope,omitempty"`
	PackageID      string  `json:"packageId,omitempty"`
	PackageName    string  `json:"packageName,omitempty"`
	Module         *Module `json:"module,omitempty"`
	Standard       bool    `json:"standard"`
	Local          bool    `json:"local"`
	Direct         bool    `json:"direct"`
	Range          Range   `json:"range"`
	Resolved       bool    `json:"resolved"`
	ResolutionNote string  `json:"resolutionNote,omitempty"`
}
type Declaration struct {
	ID                 string  `json:"id"`
	Name               string  `json:"name"`
	Kind               string  `json:"kind"`
	TestKind           string  `json:"testKind,omitempty"`
	UsageScope         string  `json:"usageScope,omitempty"`
	PackagePath        string  `json:"packagePath,omitempty"`
	Receiver           string  `json:"receiver,omitempty"`
	Signature          string  `json:"signature,omitempty"`
	Type               string  `json:"type,omitempty"`
	Alias              bool    `json:"alias,omitempty"`
	AliasedType        string  `json:"aliasedType,omitempty"`
	AliasedPackagePath string  `json:"aliasedPackagePath,omitempty"`
	AliasedModule      *Module `json:"aliasedModule,omitempty"`
	Exported           bool    `json:"exported"`
	Range              Range   `json:"range"`
}
type LibraryUsage struct {
	ID              string            `json:"id"`
	Kind            string            `json:"kind"`
	Name            string            `json:"name"`
	QualifiedName   string            `json:"qualifiedName,omitempty"`
	PackagePath     string            `json:"packagePath,omitempty"`
	PackageName     string            `json:"packageName,omitempty"`
	UsageScope      string            `json:"usageScope,omitempty"`
	Module          *Module           `json:"module,omitempty"`
	Standard        bool              `json:"standard"`
	Local           bool              `json:"local"`
	SymbolKind      string            `json:"symbolKind,omitempty"`
	Type            string            `json:"type,omitempty"`
	Signature       string            `json:"signature,omitempty"`
	Receiver        string            `json:"receiver,omitempty"`
	Method          bool              `json:"method"`
	Builtin         bool              `json:"builtin"`
	Call            bool              `json:"call"`
	ArgumentCount   int               `json:"argumentCount,omitempty"`
	Variadic        bool              `json:"variadic,omitempty"`
	Range           Range             `json:"range"`
	Enclosing       *EnclosingContext `json:"enclosing,omitempty"`
	ImportPath      string            `json:"importPath,omitempty"`
	ImportAlias     string            `json:"importAlias,omitempty"`
	ImportAliasKind string            `json:"importAliasKind,omitempty"`
	Properties      map[string]string `json:"properties,omitempty"`
}
type EnclosingContext struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	Kind       string `json:"kind,omitempty"`
	TestKind   string `json:"testKind,omitempty"`
	UsageScope string `json:"usageScope,omitempty"`
	Signature  string `json:"signature,omitempty"`
	Receiver   string `json:"receiver,omitempty"`
}
type PackageEvidence struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	PackagePath     string           `json:"packagePath"`
	Module          *Module          `json:"module,omitempty"`
	Standard        bool             `json:"standard"`
	Local           bool             `json:"local"`
	GoFiles         []string         `json:"goFiles,omitempty"`
	CompiledGoFiles []string         `json:"compiledGoFiles,omitempty"`
	OtherFiles      []string         `json:"otherFiles,omitempty"`
	Imports         []ImportUsage    `json:"imports,omitempty"`
	Declarations    []Declaration    `json:"declarations,omitempty"`
	Usages          []LibraryUsage   `json:"usages,omitempty"`
	BuildDirectives []BuildDirective `json:"buildDirectives,omitempty"`
	NativeArtifacts []NativeArtifact `json:"nativeArtifacts,omitempty"`
	SecuritySignals []SecuritySignal `json:"securitySignals,omitempty"`
	Crypto          *CryptoEvidence  `json:"crypto,omitempty"`
	Diagnostics     []Diagnostic     `json:"diagnostics,omitempty"`
}
type CallGraph struct {
	Mode         string            `json:"mode"`
	Algorithm    string            `json:"algorithm,omitempty"`
	Roots        []CallGraphRoot   `json:"roots,omitempty"`
	Reachability *ReachabilityInfo `json:"reachability,omitempty"`
	Nodes        []CallGraphNode   `json:"nodes,omitempty"`
	Edges        []CallGraphEdge   `json:"edges,omitempty"`
	// LiteralNodes and LiteralEdges are the function literals and the static
	// calls into and out of them that the graph does not hold. Counts,
	// reachability and data flow read Nodes and Edges only.
	LiteralNodes []CallGraphNode `json:"literalNodes,omitempty"`
	LiteralEdges []CallGraphEdge `json:"literalEdges,omitempty"`
	Diagnostics  []Diagnostic    `json:"diagnostics,omitempty"`
	Stats        GraphStats      `json:"stats"`
}
type ReachabilityInfo struct {
	Nodes []ReachableNode `json:"nodes,omitempty"`
	Paths []WitnessPath   `json:"paths,omitempty"`
}
type ReachableNode struct {
	NodeID             string   `json:"nodeId"`
	ReachableFromRoots bool     `json:"reachableFromRoots"`
	MinDepth           int      `json:"minDepth,omitempty"`
	RootIDs            []string `json:"rootIds,omitempty"`
}
type WitnessPath struct {
	Symbol  string   `json:"symbol"`
	NodeIDs []string `json:"nodeIds"`
	EdgeIDs []string `json:"edgeIds,omitempty"`
	Depth   int      `json:"depth"`
}
type CallGraphRoot struct {
	ID         string `json:"id"`
	Function   string `json:"function"`
	RootReason string `json:"rootReason"`
}
type GraphStats struct {
	NodeCount int `json:"nodeCount"`
	EdgeCount int `json:"edgeCount"`
}
type CallGraphNode struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Label         string   `json:"label,omitempty"`
	Kind          string   `json:"kind"`
	PackagePath   string   `json:"packagePath,omitempty"`
	PackageName   string   `json:"packageName,omitempty"`
	Module        *Module  `json:"module,omitempty"`
	PURL          string   `json:"purl,omitempty"`
	Standard      bool     `json:"standard"`
	Local         bool     `json:"local"`
	External      bool     `json:"external"`
	Synthetic     bool     `json:"synthetic,omitempty"`
	SyntheticKind string   `json:"syntheticKind,omitempty"`
	Visibility    string   `json:"visibility,omitempty"`
	Signature     string   `json:"signature,omitempty"`
	Receiver      string   `json:"receiver,omitempty"`
	Position      Position `json:"position,omitempty"`
}
type CallGraphEdge struct {
	ID            string            `json:"id"`
	SourceID      string            `json:"sourceId"`
	TargetID      string            `json:"targetId"`
	SourceName    string            `json:"sourceName,omitempty"`
	TargetName    string            `json:"targetName,omitempty"`
	SourcePURL    string            `json:"sourcePurl,omitempty"`
	SinkPURL      string            `json:"sinkPurl,omitempty"`
	PURLs         []string          `json:"purls,omitempty"`
	CallType      string            `json:"callType"`
	Static        bool              `json:"static"`
	Synthetic     bool              `json:"synthetic,omitempty"`
	Collapsed     bool              `json:"collapsed,omitempty"`
	CollapsedHops int               `json:"collapsedHops,omitempty"`
	Via           []string          `json:"via,omitempty"`
	Position      Position          `json:"position,omitempty"`
	Description   string            `json:"description,omitempty"`
	Properties    map[string]string `json:"properties,omitempty"`
}
type DataFlowPattern struct {
	Target              string   `json:"target"`
	Kind                string   `json:"kind"`
	Match               string   `json:"match"`
	Pattern             string   `json:"pattern"`
	Category            string   `json:"category,omitempty"`
	PURL                string   `json:"purl,omitempty"`
	Description         string   `json:"description,omitempty"`
	TaintKinds          []string `json:"taintKinds,omitempty"`
	RemovesTaintKinds   []string `json:"removesTaintKinds,omitempty"`
	SanitizesCategories []string `json:"sanitizesCategories,omitempty"`
	RelevantArguments   []int    `json:"relevantArguments,omitempty"`
	// WritesToArguments lists argument positions whose pointed-to memory the
	// call fills from its other arguments, as io.Copy fills its destination and
	// json.Unmarshal fills the value behind its pointer. Without it the taint of
	// what went in is lost at the call, because nothing was returned.
	WritesToArguments []int `json:"writesToArguments,omitempty"`
	// ArgumentLiterals constrains the pattern to call sites whose first
	// source-level argument is one of these string constants, compared
	// case-insensitively. It is how a header-reading call is a source for the
	// forwarded header family rather than for every header: the pattern
	// matches the symbol and the call must name the literal.
	ArgumentLiterals []string `json:"argumentLiterals,omitempty"`
	ReceiverRelevant bool     `json:"receiverRelevant,omitempty"`
	RuleID           string   `json:"ruleId,omitempty"`
	RuleName         string   `json:"ruleName,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	RiskScore        int      `json:"riskScore,omitempty"`
	Confidence       string   `json:"confidence,omitempty"`
}
type DataFlowPatternSet struct {
	Sources      []DataFlowPattern `json:"sources,omitempty"`
	Sinks        []DataFlowPattern `json:"sinks,omitempty"`
	Passthroughs []DataFlowPattern `json:"passthroughs,omitempty"`
	Sanitizers   []DataFlowPattern `json:"sanitizers,omitempty"`
	Packs        []string          `json:"packs,omitempty"`
}
type DataFlowNode struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Name        string            `json:"name,omitempty"`
	Symbol      string            `json:"symbol,omitempty"`
	Type        string            `json:"type,omitempty"`
	PackagePath string            `json:"packagePath,omitempty"`
	Module      *Module           `json:"module,omitempty"`
	PURL        string            `json:"purl,omitempty"`
	FunctionID  string            `json:"functionId,omitempty"`
	Function    string            `json:"function,omitempty"`
	Position    Position          `json:"position,omitempty"`
	Source      bool              `json:"source,omitempty"`
	Sink        bool              `json:"sink,omitempty"`
	Category    string            `json:"category,omitempty"`
	TaintKinds  []string          `json:"taintKinds,omitempty"`
	FieldPath   string            `json:"fieldPath,omitempty"`
	Confidence  string            `json:"confidence,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}
type DataFlowEdge struct {
	ID         string            `json:"id"`
	SourceID   string            `json:"sourceId"`
	TargetID   string            `json:"targetId"`
	Kind       string            `json:"kind"`
	Label      string            `json:"label,omitempty"`
	Position   Position          `json:"position,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}
type DataFlowSlice struct {
	ID                string   `json:"id"`
	SourceID          string   `json:"sourceId"`
	SinkID            string   `json:"sinkId"`
	FlowKey           string   `json:"flowKey,omitempty"`
	DuplicateOf       string   `json:"duplicateOf,omitempty"`
	DuplicateIndex    int      `json:"duplicateIndex,omitempty"`
	NodeIDs           []string `json:"nodeIds,omitempty"`
	EdgeIDs           []string `json:"edgeIds,omitempty"`
	EdgeKinds         []string `json:"edgeKinds,omitempty"`
	SanitizerNodeIDs  []string `json:"sanitizerNodeIds,omitempty"`
	PathLength        int      `json:"pathLength,omitempty"`
	SourceCategory    string   `json:"sourceCategory,omitempty"`
	SinkCategory      string   `json:"sinkCategory,omitempty"`
	SourceName        string   `json:"sourceName,omitempty"`
	SourceSymbol      string   `json:"sourceSymbol,omitempty"`
	SourceFunction    string   `json:"sourceFunction,omitempty"`
	SourcePackagePath string   `json:"sourcePackagePath,omitempty"`
	SourcePURL        string   `json:"sourcePurl,omitempty"`
	SinkName          string   `json:"sinkName,omitempty"`
	SinkSymbol        string   `json:"sinkSymbol,omitempty"`
	SinkFunction      string   `json:"sinkFunction,omitempty"`
	SinkPackagePath   string   `json:"sinkPackagePath,omitempty"`
	SinkPURL          string   `json:"sinkPurl,omitempty"`
	PURLs             []string `json:"purls,omitempty"`
	SinkArgument      string   `json:"sinkArgument,omitempty"`
	SinkArgumentIndex *int     `json:"sinkArgumentIndex,omitempty"`
	TaintKinds        []string `json:"taintKinds,omitempty"`
	FieldPaths        []string `json:"fieldPaths,omitempty"`
	// CrossesDependency and DependencyHops record that the taint left the
	// module under analysis. They are first-class fields rather than something
	// a consumer infers from node module attribution, because an engine that
	// fails to attribute modules then reports zero crossings and looks correct.
	CrossesDependency bool `json:"crossesDependency,omitempty"`
	DependencyHops    int  `json:"dependencyHops,omitempty"`
	// ReachableFromRoots states whether any function this slice traverses is
	// reachable from the resolved entry roots in an RTA call graph, whatever
	// --callgraph selected. --include-all-flows keeps slices that live
	// entirely inside a dependency the application never calls, because
	// dropping them would lose the dependency-internal flows that flag exists
	// to preserve; this field is what lets a consumer tell those apart from
	// flows the application can actually drive. It is a pointer so absent
	// means "not computed" (no main function and no exported API to start
	// from, or no graph could be built; DataFlowEvidence.SliceReachability
	// says which) and never "unreachable". "Reachable" is function-level: a
	// slice counts once one of its functions is reached, even if no reaching
	// caller passes tainted data.
	ReachableFromRoots *bool             `json:"reachableFromRoots,omitempty"`
	RuleID             string            `json:"ruleId,omitempty"`
	RuleName           string            `json:"ruleName,omitempty"`
	Severity           string            `json:"severity,omitempty"`
	RiskScore          int               `json:"riskScore,omitempty"`
	SourceScope        string            `json:"sourceScope,omitempty"`
	SinkScope          string            `json:"sinkScope,omitempty"`
	SourceCriticality  string            `json:"sourceCriticality,omitempty"`
	SinkCriticality    string            `json:"sinkCriticality,omitempty"`
	Confidence         string            `json:"confidence,omitempty"`
	Description        string            `json:"description,omitempty"`
	Properties         map[string]string `json:"properties,omitempty"`
}
type DataFlowSummaryFlow struct {
	ParameterIndex int      `json:"parameterIndex"`
	ResultIndex    int      `json:"resultIndex,omitempty"`
	FieldPath      string   `json:"fieldPath,omitempty"`
	Categories     []string `json:"categories,omitempty"`
	TaintKinds     []string `json:"taintKinds,omitempty"`
}
type DataFlowMethodSummary struct {
	FunctionID       string                `json:"functionId"`
	Function         string                `json:"function"`
	PackagePath      string                `json:"packagePath,omitempty"`
	ParamToReturn    []DataFlowSummaryFlow `json:"paramToReturn,omitempty"`
	ParamToSink      []DataFlowSummaryFlow `json:"paramToSink,omitempty"`
	ReceiverToReturn bool                  `json:"receiverToReturn,omitempty"`
	Passthrough      bool                  `json:"passthrough,omitempty"`
	Confidence       string                `json:"confidence,omitempty"`
	Properties       map[string]string     `json:"properties,omitempty"`
}
type DataFlowStats struct {
	SourceCount            int      `json:"sourceCount"`
	SinkCount              int      `json:"sinkCount"`
	SliceCount             int      `json:"sliceCount"`
	NodeCount              int      `json:"nodeCount"`
	EdgeCount              int      `json:"edgeCount"`
	SummaryCount           int      `json:"summaryCount"`
	CandidateFunctionCount int      `json:"candidateFunctionCount,omitempty"`
	FunctionCount          int      `json:"functionCount"`
	SkippedFunctionCount   int      `json:"skippedFunctionCount,omitempty"`
	InstructionCount       int      `json:"instructionCount"`
	WorkerCount            int      `json:"workerCount,omitempty"`
	ElapsedMillis          int      `json:"elapsedMillis,omitempty"`
	Truncated              bool     `json:"truncated,omitempty"`
	TruncationReasons      []string `json:"truncationReasons,omitempty"`
	UniqueFlowCount        int      `json:"uniqueFlowCount,omitempty"`
	DuplicateSliceCount    int      `json:"duplicateSliceCount,omitempty"`
	DuplicateGroupCount    int      `json:"duplicateGroupCount,omitempty"`
	MaxPathLength          int      `json:"maxPathLength,omitempty"`
	AveragePathLength      float64  `json:"averagePathLength,omitempty"`
	SanitizedSliceCount    int      `json:"sanitizedSliceCount,omitempty"`
}
type DataFlowEvidence struct {
	Engine      string                  `json:"engine,omitempty"` // "legacy" or "seam"
	Mode        string                  `json:"mode"`
	Nodes       []DataFlowNode          `json:"nodes,omitempty"`
	Edges       []DataFlowEdge          `json:"edges,omitempty"`
	Slices      []DataFlowSlice         `json:"slices,omitempty"`
	Patterns    *DataFlowPatternSet     `json:"patterns,omitempty"`
	Summaries   []DataFlowMethodSummary `json:"summaries,omitempty"`
	Diagnostics []Diagnostic            `json:"diagnostics,omitempty"`
	Stats       DataFlowStats           `json:"stats"`
	// SliceReachability records how the per-slice reachableFromRoots verdicts
	// were produced, so a consumer can decide whether a false is trustworthy
	// enough to act on.
	SliceReachability *DataFlowSliceReachability `json:"sliceReachability,omitempty"`
}

// DataFlowSliceReachability describes the computation behind every slice's
// reachableFromRoots. The counts are never omitted: zero rooted slices is an
// answer, and it must not read the same as "not computed".
type DataFlowSliceReachability struct {
	// Status is "computed" when every slice carries a verdict, "skipped" when
	// none does, and "partial" when a module of a multi-module run has no
	// verdict, which also leaves ReachablePackages incomplete.
	Status string `json:"status"`
	// Reason explains a skipped or partial status: "no-entry-roots" when the
	// only roots are package initializers and the exported API of the module
	// cannot be established, "callgraph-unavailable" when no graph could be
	// built.
	Reason string `json:"reason,omitempty"`
	// Algorithm is the call graph the verdicts were computed on: "rta", or
	// "cha" when RTA panicked and the conservative fallback ran. Multi-module
	// runs that used different algorithms list them comma-separated.
	Algorithm string `json:"algorithm,omitempty"`
	// RootKinds are the distinct reasons the resolved roots were selected
	// (main, init, exported, handler, synthetic-registration, ...). Without
	// --roots, exported names a module without a main function that was judged
	// from its exported API.
	RootKinds []string `json:"rootKinds,omitempty"`
	// ReachablePackages lists the non-standard packages holding at least one
	// function, other than a package initializer, that the roots reach in
	// the same graph. A package whose only reached function is its init was
	// merely imported (blank imports run init); one whose init registered a
	// value the program later dispatches to — a database/sql driver — shows
	// up through that dispatch. This lets a consumer gate call-graph usage
	// evidence on the same sound graph without depending on --callgraph.
	ReachablePackages []string `json:"reachablePackages,omitempty"`
	// ReachableStandardPackages lists the packages of the standard library by
	// the same rule. They are listed only when standard-library evidence was
	// requested.
	ReachableStandardPackages []string `json:"reachableStandardPackages,omitempty"`
	RootCount                 int      `json:"rootCount"`
	RootedSliceCount          int      `json:"rootedSliceCount"`
	UnrootedSliceCount        int      `json:"unrootedSliceCount"`
}
type Stats struct {
	PackageCount            int `json:"packageCount"`
	ModuleCount             int `json:"moduleCount"`
	FileCount               int `json:"fileCount"`
	GeneratedFileCount      int `json:"generatedFileCount"`
	ImportCount             int `json:"importCount"`
	DeclarationCount        int `json:"declarationCount"`
	UsageCount              int `json:"usageCount"`
	RuntimeUsageCount       int `json:"runtimeUsageCount"`
	TestUsageCount          int `json:"testUsageCount"`
	BenchmarkUsageCount     int `json:"benchmarkUsageCount"`
	FuzzUsageCount          int `json:"fuzzUsageCount"`
	ExampleUsageCount       int `json:"exampleUsageCount"`
	BuildDirectiveCount     int `json:"buildDirectiveCount"`
	NativeArtifactCount     int `json:"nativeArtifactCount"`
	NativeBoundaryCount     int `json:"nativeBoundaryCount"`
	BuildShapeDeltaCount    int `json:"buildShapeDeltaCount"`
	APIEndpointCount        int `json:"apiEndpointCount"`
	ExternalURLCount        int `json:"externalUrlCount"`
	ServiceCount            int `json:"serviceCount"`
	SecuritySignalCount     int `json:"securitySignalCount"`
	GoModReplaceCount       int `json:"goModReplaceCount"`
	GoModExcludeCount       int `json:"goModExcludeCount"`
	VendorModuleCount       int `json:"vendorModuleCount"`
	WorkspaceModuleCount    int `json:"workspaceModuleCount"`
	PrivateModuleHintCount  int `json:"privateModuleHintCount"`
	LicenseFileModuleCount  int `json:"licenseFileModuleCount"`
	CryptoLibraryCount      int `json:"cryptoLibraryCount"`
	CryptoAssetCount        int `json:"cryptoAssetCount"`
	CryptoOperationCount    int `json:"cryptoOperationCount"`
	CryptoMaterialCount     int `json:"cryptoMaterialCount"`
	CryptoProtocolCount     int `json:"cryptoProtocolCount"`
	CryptoFindingCount      int `json:"cryptoFindingCount"`
	DataFlowSourceCount     int `json:"dataFlowSourceCount"`
	DataFlowSinkCount       int `json:"dataFlowSinkCount"`
	DataFlowSliceCount      int `json:"dataFlowSliceCount"`
	CgoPackageCount         int `json:"cgoPackageCount"`
	CgoDirectiveCount       int `json:"cgoDirectiveCount"`
	CgoRiskyFlagCount       int `json:"cgoRiskyFlagCount"`
	CgoUnloadedPackageCount int `json:"cgoUnloadedPackageCount"`
	// MemorySafetyFindingCount counts the findings of the shared memory-safety
	// contract. Absent from the JSON when the memory-safety mode did not run,
	// so older reports keep their shape.
	MemorySafetyFindingCount int `json:"memorySafetyFindingCount,omitempty"`
	DiagnosticCount          int `json:"diagnosticCount"`
}

type GoModDirective struct {
	Kind             string            `json:"kind"`
	ModulePath       string            `json:"modulePath,omitempty"`
	Version          string            `json:"version,omitempty"`
	TargetModulePath string            `json:"targetModulePath,omitempty"`
	TargetVersion    string            `json:"targetVersion,omitempty"`
	LocalReplacement bool              `json:"localReplacement,omitempty"`
	TargetPathKind   string            `json:"targetPathKind,omitempty"`
	Source           string            `json:"source,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
}
type ModuleCompliance struct {
	Path                   string            `json:"path,omitempty"`
	Version                string            `json:"version,omitempty"`
	PURL                   string            `json:"purl,omitempty"`
	Main                   bool              `json:"main,omitempty"`
	Vendored               bool              `json:"vendored,omitempty"`
	PrivateModuleCandidate bool              `json:"privateModuleCandidate,omitempty"`
	LicenseFiles           []string          `json:"licenseFiles,omitempty"`
	Properties             map[string]string `json:"properties,omitempty"`
}

// CgoEvidence describes what crossed the Go/C boundary and the risk in the
// build inputs that drive the host C toolchain. It is collected by reading
// source textually, never by running the toolchain, so it is present whatever
// CGO_ENABLED the load ran with.
//
// Everything here is a name or a count. Flag values, paths, pkg-config
// package names that look like paths and environment values never appear,
// because a report travels further than the analyst's terminal.
type CgoEvidence struct {
	Mode                 string              `json:"mode"` // "enabled" or "disabled"
	ToolchainVersion     string              `json:"toolchainVersion,omitempty"`
	ToolchainPatched     bool                `json:"toolchainPatched"`
	EnvOverrideNames     []string            `json:"envOverrideNames,omitempty"`
	PackageCount         int                 `json:"packageCount"`
	FileCount            int                 `json:"fileCount"`
	DirectiveCount       int                 `json:"directiveCount"`
	RiskyFlagCount       int                 `json:"riskyFlagCount"`
	RiskyFlags           []string            `json:"riskyFlags,omitempty"`
	RiskCategories       []string            `json:"riskCategories,omitempty"`
	PkgConfigCount       int                 `json:"pkgConfigCount"`
	SysoCount            int                 `json:"sysoCount"`
	SysoInvalidCount     int                 `json:"sysoInvalidCount"`
	UnloadedPackageCount int                 `json:"unloadedPackageCount"`
	Packages             []CgoPackageSummary `json:"packages,omitempty"`
	// UntypedPointerCheckCount counts the C call arguments the pointer-check
	// analysis found cgo checks with no type information, after arguments
	// rooted in C-owned memory were excluded. The findings themselves are
	// SecuritySignals with the cgo-pointer-check-untyped category.
	UntypedPointerCheckCount int `json:"untypedPointerCheckCount,omitempty"`
	// UnpinnedReachableCount counts the C call arguments whose pointed-to type
	// is recursive or deeper than the two levels cgo's check reaches, where the
	// enclosing function did not pin the values. Signals carry the
	// cgo-unpinned-reachable category.
	UnpinnedReachableCount int `json:"unpinnedReachableCount,omitempty"`
	// CallSites are the per-call-site pointer-check records, ordered by
	// position. They carry the argument shapes and memory owners for every C
	// call the analysis walked, including the ones that produced no finding.
	CallSites []NativeCallSite `json:"callSites,omitempty"`
	// GocheckDisabled states that pointer checking is turned off somewhere the
	// analysis saw it: the load environment, or a build or runtime
	// configuration file in a module that contains cgo.
	GocheckDisabled bool `json:"gocheckDisabled,omitempty"`
	// GocheckEnvDisabled isolates the environment case, where GODEBUG names
	// cgocheck=0 in the environment the packages were loaded with. The value
	// itself is never reported, only the fact.
	GocheckEnvDisabled bool `json:"gocheckEnvDisabled,omitempty"`
	// GocheckFileDisabledCount counts the configuration files that turn cgo
	// checking off. Signals carry their positions.
	GocheckFileDisabledCount int `json:"gocheckFileDisabledCount,omitempty"`
	// Gocheck2Enabled states that GOEXPERIMENT=cgocheck2 was seen, which turns
	// the stronger whole-program check on. Informational.
	Gocheck2Enabled bool `json:"gocheck2Enabled,omitempty"`
}

// CgoPackageSummary is the cgo evidence of one package. ModulePath names the
// module that owns the package so a consumer can attach findings to the right
// component, including for packages that were only read textually because cgo
// was off and the loader never returned them.
type CgoPackageSummary struct {
	PackagePath      string   `json:"packagePath"`
	ModulePath       string   `json:"modulePath,omitempty"`
	Loaded           bool     `json:"loaded"`
	FileCount        int      `json:"fileCount"`
	DirectiveCount   int      `json:"directiveCount"`
	RiskyFlags       []string `json:"riskyFlags,omitempty"`
	RiskCategories   []string `json:"riskCategories,omitempty"`
	PkgConfigCount   int      `json:"pkgConfigCount,omitempty"`
	SysoCount        int      `json:"sysoCount,omitempty"`
	SysoInvalidCount int      `json:"sysoInvalidCount,omitempty"`
}

type SupplyChainEvidence struct {
	GoDirectiveVersion     string             `json:"goDirectiveVersion,omitempty"`
	ToolchainDirective     string             `json:"toolchainDirective,omitempty"`
	GoWorkPresent          bool               `json:"goWorkPresent,omitempty"`
	WorkspaceModuleCount   int                `json:"workspaceModuleCount,omitempty"`
	VendorDirectoryPresent bool               `json:"vendorDirectoryPresent,omitempty"`
	VendorModuleCount      int                `json:"vendorModuleCount,omitempty"`
	Replaces               []GoModDirective   `json:"replaces,omitempty"`
	Excludes               []GoModDirective   `json:"excludes,omitempty"`
	Modules                []ModuleCompliance `json:"modules,omitempty"`
	Properties             map[string]string  `json:"properties,omitempty"`
}
type Report struct {
	Tool             ToolInfo          `json:"tool"`
	Runtime          RuntimeInfo       `json:"runtime"`
	Options          AnalysisOptions   `json:"options"`
	RootModules      []Module          `json:"rootModules,omitempty"`
	Modules          []Module          `json:"modules,omitempty"`
	Packages         []PackageEvidence `json:"packages,omitempty"`
	Files            []FileEvidence    `json:"files,omitempty"`
	Imports          []ImportUsage     `json:"imports,omitempty"`
	Declarations     []Declaration     `json:"declarations,omitempty"`
	Usages           []LibraryUsage    `json:"usages,omitempty"`
	BuildDirectives  []BuildDirective  `json:"buildDirectives,omitempty"`
	NativeArtifacts  []NativeArtifact  `json:"nativeArtifacts,omitempty"`
	NativeBoundary   []NativeCall      `json:"nativeBoundary,omitempty"`
	BuildShapeDeltas []BuildShapeDelta `json:"buildShapeDeltas,omitempty"`
	APIEndpoints     []APIEndpoint     `json:"apiEndpoints,omitempty"`
	ExternalURLs     []ExternalURL     `json:"externalUrls,omitempty"`
	Services         []ServiceEvidence `json:"services,omitempty"`
	SecuritySignals  []SecuritySignal  `json:"securitySignals,omitempty"`
	// MemorySafetyFindings holds the memory-safety findings of the shared
	// rusi/golem/kosi contract, in the camelCase shape
	// scripts/memsafe/finding.schema.json pins.
	MemorySafetyFindings []MemorySafetyFinding `json:"memorySafetyFindings,omitempty"`
	Crypto               *CryptoEvidence       `json:"crypto,omitempty"`
	DataFlow             *DataFlowEvidence     `json:"dataFlow,omitempty"`
	SupplyChain          *SupplyChainEvidence  `json:"supplyChain,omitempty"`
	Cgo                  *CgoEvidence          `json:"cgo,omitempty"`
	CallGraph            *CallGraph            `json:"callGraph,omitempty"`
	Diagnostics          []Diagnostic          `json:"diagnostics,omitempty"`
	Stats                Stats                 `json:"stats"`
	// LoadFailure is the first cause when no package of any requested module
	// loaded because the load failed. It is not part of the document; the
	// command line turns it into a non-zero exit after writing the report.
	LoadFailure string `json:"-"`
	// LoadIncomplete is true when a load had an error or left a package out.
	// It is not part of the document; runtime.modulesComplete is made from it.
	LoadIncomplete bool `json:"-"`
	// LoadedPackages holds the import path of every loaded package,
	// dependencies included. It is not part of the document.
	LoadedPackages map[string]bool `json:"-"`
}
