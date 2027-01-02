package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/textproto"
	"os"
	"os/signal"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/spf13/cobra"

	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	sbomio "github.com/aquasecurity/trivy/pkg/sbom/io"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
	xos "github.com/aquasecurity/trivy/pkg/x/os"

	_ "modernc.org/sqlite" // go-rpmdb opens rpmdb.sqlite files with the driver "sqlite"
)

const (
	groupScanning = "scanning"
	groupUtility  = "utility"

	propertyInstalledFile         = "InstalledFile"
	propertyInstalledFileCount    = "InstalledFileCount"
	propertyGhostInstalledFile    = "GhostInstalledFile"
	propertyInstalledCommand      = "InstalledCommand"
	propertyInstalledCommandPath  = "InstalledCommandPath"
	propertyInstalledCommandCount = "InstalledCommandCount"
	propertyCapability            = "Capability"
	propertyCapabilityCount       = "CapabilityCount"
	propertyPackageArchitecture   = "PackageArchitecture"
	propertyPackageOrigin         = "PackageOrigin"
	propertyPackageSource         = "PackageSource"
	propertyPackageLibc           = "PackageLibc"
	propertyPackageStatus         = "PackageStatus"
	propertyPackageVendor         = "PackageVendor"
	propertyOSFamily              = "OSFamily"
	propertyOSName                = "OSName"
	propertyOSEOL                 = "OSEOL"
	propertyOSExtended            = "OSExtendedSupport"
)

type enrichmentOptions struct {
	includeCapabilities   bool
	includeInstalledFiles bool
	includeInstalledCmds  bool
}

type packageDecoration struct {
	capabilities          []string
	installedFiles        []string
	ghostInstalledFiles   []string
	installedCommands     []string
	installedCommandPaths []string
	architecture          string
	maintainer            string
	origin                string
	source                string
	status                string
	vendor                string
}

func main() {
	_ = os.Setenv("TRIVY_OFFLINE_SCAN", "true")
	_ = os.Setenv("TRIVY_DISABLE_TELEMETRY", "true")
	_ = os.Setenv("TRIVY_SKIP_VERSION_CHECK", "true")
	stopping := removeTemporaryFilesOnSignal()
	os.Exit(func() int {
		// Runs after a failed scan as well. Nothing can be scanned after it in
		// the same process.
		defer removeTemporaryFiles()
		status := run()
		if stopping.Load() {
			// The scan may have failed because its files are gone. The signal
			// handler ends the process.
			select {}
		}
		return status
	}())
}

func run() int {
	globalFlags := flag.NewGlobalFlagGroup()
	app := newRootCommand(globalFlags)
	app.Use = "trivy-cdxgen [global flags] command [flags] target"
	app.Short = "cdxgen-focused Trivy wrapper"
	app.Long = "Trivy wrapper tailored for cdxgen rootfs SBOM generation"
	app.Example = `  # Generate a CycloneDX SBOM from an unpacked root filesystem
  $ trivy-cdxgen rootfs --output rootfs.cdx /tmp/rootfs`
	app.AddGroup(
		&cobra.Group{ID: groupScanning, Title: "Scanning Commands"},
		&cobra.Group{ID: groupUtility, Title: "Utility Commands"},
	)
	app.SetCompletionCommandGroupID(groupUtility)
	app.SetHelpCommandGroupID(groupUtility)
	app.AddCommand(
		newRootfsCommand(globalFlags),
		newVersionCommand(globalFlags),
	)
	if cmd, err := app.ExecuteC(); err != nil {
		// The scan commands silence cobra's own error output; say why they
		// failed once, as cobra does for the root command.
		if cmd.SilenceErrors {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		return 1
	}
	return 0
}

// removeTemporaryFiles removes the directory into which Trivy unpacks the package
// databases, if this process has one. Other scans that run at the same time have
// their own.
func removeTemporaryFiles() {
	// A scan that is still running can add a file while its directory is being
	// removed. It cannot once the directory is gone.
	var err error
	for range 10 {
		if err = xos.Cleanup(); err == nil {
			return
		}
	}
	log.Warn("The temporary files could not be removed", log.Err(err))
}

// removeTemporaryFilesOnSignal does the same when the process is told to stop, as
// cdxgen does when a scan takes too long. It does not wait for the scan, and
// exits with the status a shell reports for the signal. The result tells whether
// a signal was received.
func removeTemporaryFilesOnSignal() *atomic.Bool {
	stopping := new(atomic.Bool)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		received := <-signals
		stopping.Store(true)
		// The scan may be creating its directory right now, and Cleanup passes
		// over one that is not ready. This waits until it is. Without a
		// directory it creates one, so that the scan cannot do so later.
		xos.TempDir()
		removeTemporaryFiles()
		status := 1
		if number, ok := received.(syscall.Signal); ok {
			status = 128 + int(number)
		}
		os.Exit(status)
	}()
	return stopping
}

func newRootfsCommand(globalFlags *flag.GlobalFlagGroup) *cobra.Command {
	reportFlagGroup := flag.NewReportFlagGroup()
	reportFlagGroup.ReportFormat = nil
	reportFlagGroup.Compliance = nil

	packageFlagGroup := flag.NewPackageFlagGroup()
	packageFlagGroup.IncludeDevDeps = nil

	cacheFlagGroup := flag.NewCacheFlagGroup()
	cacheFlagGroup.CacheBackend.Default = string(cache.TypeMemory)

	rootfsFlags := flag.Flags{
		globalFlags,
		cacheFlagGroup,
		flag.NewDBFlagGroup(),
		flag.NewLicenseFlagGroup(),
		flag.NewMisconfFlagGroup(),
		flag.NewModuleFlagGroup(),
		packageFlagGroup,
		flag.NewClientFlags(),
		flag.NewRegistryFlagGroup(),
		flag.NewRegoFlagGroup(),
		reportFlagGroup,
		flag.NewScanFlagGroup(),
		flag.NewSecretFlagGroup(),
		flag.NewVulnerabilityFlagGroup(),
	}

	cmd := &cobra.Command{
		Use:     "rootfs [flags] ROOTDIR",
		GroupID: groupScanning,
		Short:   "Generate an OS-package CycloneDX SBOM from an unpacked root filesystem",
		Example: `  # Generate a CycloneDX SBOM for an unpacked root filesystem
  $ trivy-cdxgen rootfs --output result.cdx /tmp/rootfs`,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if err := rootfsFlags.Bind(cmd); err != nil {
				return fmt.Errorf("flag bind error: %w", err)
			}
			return validateSingleTarget(args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			options, err := rootfsFlags.ToOptions(args)
			if err != nil {
				return fmt.Errorf("flag error: %w", err)
			}
			applyCDXGenDefaults(&options)
			return runTarget(cmd.Context(), options, args[0])
		},
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	rootfsFlags.AddFlags(cmd)
	return cmd
}

func validateSingleTarget(args []string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("requires exactly one root filesystem path")
	}
	return nil
}

func applyCDXGenDefaults(opts *flag.Options) {
	opts.DisableTelemetry = true
	opts.ExitCode = 0
	opts.Format = trivytypes.FormatCycloneDX
	opts.NoProgress = true
	opts.OfflineScan = true
	opts.PkgTypes = []string{trivytypes.PkgTypeOS, trivytypes.PkgTypeLibrary}
	opts.Quiet = !opts.Debug
	opts.Scanners = trivytypes.Scanners{trivytypes.SBOMScanner}
	opts.SkipDBUpdate = true
	opts.DisabledAnalyzers = append(opts.DisabledAnalyzers, cdxgenDisabledLanguageAnalyzers()...)
	opts.SkipFiles = append(opts.SkipFiles,
		"**/*.jar",
		"**/*.war",
		"**/*.par",
		"**/*.ear",
	)
	opts.SkipJavaDBUpdate = true
	opts.SkipVersionCheck = true
}

func cdxgenDisabledLanguageAnalyzers() []analyzer.Type {
	disabled := make([]analyzer.Type, 0, len(analyzer.TypeLanguages))
	for _, analyzerType := range analyzer.TypeLanguages {
		switch analyzerType {
		case analyzer.TypeGoBinary, analyzer.TypeGoMod:
			continue
		default:
			disabled = append(disabled, analyzerType)
		}
	}
	return disabled
}

func loadEnrichmentOptions() enrichmentOptions {
	return enrichmentOptions{
		includeCapabilities:   envBool("TRIVY_CDXGEN_INCLUDE_OS_CAPABILITIES", true),
		includeInstalledFiles: envBool("TRIVY_CDXGEN_INCLUDE_OS_FILES", true),
		includeInstalledCmds:  envBool("TRIVY_CDXGEN_INCLUDE_OS_COMMANDS", true),
	}
}

func envBool(name string, defaultValue bool) bool {
	value, ok := os.LookupEnv(name)
	if !ok {
		return defaultValue
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return defaultValue
	}
}

func enrichReportBOM(report *trivytypes.Report, target string, targetKind targetKind, opts enrichmentOptions) error {
	if report == nil || report.ArtifactName == "" && len(report.Results) == 0 {
		return nil
	}
	if targetKind == targetRootfs {
		nameOSPackages(report, target)
		correctAPKSourceVersions(report.Results, target)
	}
	removeSelfDependencies(report.Results)
	nameGoPrograms(report.Results)
	bom, err := sbomio.NewEncoder(sbomio.WithBOMRef()).Encode(*report)
	if err != nil {
		return err
	}

	var databases packageDatabases
	if targetKind == targetRootfs {
		databases = readPackageDatabases(target)
		addMissingDependencies(bom, report.Results, databases)
	}
	decorations := collectPackageDecorations(report.Results, databases, targetKind, opts)
	for _, component := range bom.Components() {
		if component.Type == core.TypeOS && report.Metadata.OS != nil {
			component.Properties = appendProperties(component.Properties,
				core.Property{Name: propertyOSFamily, Value: string(report.Metadata.OS.Family)},
				core.Property{Name: propertyOSName, Value: report.Metadata.OS.Name},
				core.Property{Name: propertyOSEOL, Value: strconv.FormatBool(report.Metadata.OS.Eosl)},
				core.Property{Name: propertyOSExtended, Value: strconv.FormatBool(report.Metadata.OS.Extended)},
			)
		}

		if report.Metadata.OS != nil {
			normalizeAlpaquitaPurl(component, report.Metadata.OS.Name)
		}

		pkgID := propertyValue(component.Properties, core.PropertyPkgID)
		if pkgID == "" {
			continue
		}
		decoration, ok := decorations[pkgID]
		if !ok {
			continue
		}
		applyPackageNativeIdentity(component, decoration)
		component.Properties = appendPackageProperties(component.Properties, decoration, opts)
	}

	report.BOM = bom
	return nil
}

// nameGoPrograms records the program that each Go module was found in as the
// FilePath property of the module. Trivy names the program only in the component
// above its modules, which cdxgen does not keep.
func nameGoPrograms(results trivytypes.Results) {
	for _, result := range results {
		if result.Type != ftypes.GoBinary {
			continue
		}
		for i := range result.Packages {
			if result.Packages[i].FilePath == "" {
				result.Packages[i].FilePath = result.Target
			}
		}
	}
}

func collectPackageDecorations(results trivytypes.Results, databases packageDatabases, targetKind targetKind, opts enrichmentOptions) map[string]packageDecoration {
	decorations := make(map[string]packageDecoration)
	rootfsTarget := ""
	var metadataByPackage map[string]packageDecoration
	if targetKind == targetRootfs {
		rootfsTarget = databases.rootfs
		var needFiles map[string]struct{}
		if opts.includeInstalledFiles || opts.includeInstalledCmds {
			needFiles = packagesToList(results)
		}
		metadataByPackage = collectPackageMetadata(databases, opts, needFiles)
	}
	for _, result := range results {
		if result.Class != trivytypes.ClassOSPkg {
			continue
		}
		for _, pkg := range result.Packages {
			pkgID := normalizePkgID(pkg)
			decoration := decorations[pkgID]
			metadata := metadataByPackage[pkgID]
			pkgFiles := pkg.InstalledFiles
			if len(metadata.installedFiles) > 0 {
				pkgFiles = metadata.installedFiles
			}
			if opts.includeCapabilities {
				decoration.capabilities = append(decoration.capabilities, metadata.capabilities...)
			}
			if opts.includeInstalledFiles {
				decoration.installedFiles = append(decoration.installedFiles, pkgFiles...)
			}
			if opts.includeInstalledCmds {
				paths, installedCommands := extractInstalledCommands(rootfsTarget, pkgFiles)
				decoration.installedCommandPaths = append(decoration.installedCommandPaths, paths...)
				decoration.installedCommands = append(decoration.installedCommands, installedCommands...)
			}
			decoration.architecture = firstNonEmpty(metadata.architecture, decoration.architecture)
			decoration.maintainer = firstNonEmpty(metadata.maintainer, decoration.maintainer)
			decoration.origin = firstNonEmpty(metadata.origin, decoration.origin)
			decoration.source = firstNonEmpty(metadata.source, decoration.source)
			decoration.status = firstNonEmpty(metadata.status, decoration.status)
			decoration.vendor = firstNonEmpty(metadata.vendor, decoration.vendor)
			decoration.ghostInstalledFiles = append(decoration.ghostInstalledFiles, metadata.ghostInstalledFiles...)
			installedFiles := uniqueSorted(decoration.installedFiles)
			// A ghost path is only kept when the same package also reports it as
			// installed, which no package does when installed files are left out.
			ghostInstalledFiles := slices.DeleteFunc(uniqueSorted(decoration.ghostInstalledFiles), func(ghostFile string) bool {
				_, found := slices.BinarySearch(installedFiles, ghostFile)
				return !found
			})
			decorations[pkgID] = packageDecoration{
				capabilities:          uniqueSorted(decoration.capabilities),
				installedFiles:        installedFiles,
				ghostInstalledFiles:   ghostInstalledFiles,
				installedCommands:     uniqueSorted(decoration.installedCommands),
				installedCommandPaths: uniqueSorted(decoration.installedCommandPaths),
				architecture:          decoration.architecture,
				maintainer:            decoration.maintainer,
				origin:                decoration.origin,
				source:                decoration.source,
				status:                decoration.status,
				vendor:                decoration.vendor,
			}
		}
	}
	return decorations
}

func normalizePkgID(pkg ftypes.Package) string {
	if pkg.ID != "" {
		return pkg.ID
	}
	return fmt.Sprintf("%s@%s", pkg.Name, pkg.Version)
}

func extractInstalledCommands(rootfsTarget string, installedFiles []string) ([]string, []string) {
	var commandPaths []string
	var commandNames []string
	for _, installedFile := range uniqueSorted(installedFiles) {
		if !looksLikeCommandPath(installedFile) {
			continue
		}
		if rootfsTarget != "" && !isExecutableOnDisk(rootfsTarget, installedFile) {
			continue
		}
		commandPaths = append(commandPaths, installedFile)
		commandNames = append(commandNames, path.Base(installedFile))
	}
	return uniqueSorted(commandPaths), uniqueSorted(commandNames)
}

func looksLikeCommandPath(installedFile string) bool {
	cleanPath := path.Clean(installedFile)
	if cleanPath == "." || cleanPath == "/" || strings.HasSuffix(cleanPath, "/") {
		return false
	}
	segments := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments[:len(segments)-1] {
		switch segment {
		case "bin", "sbin", "libexec":
			return true
		}
	}
	return false
}

func isExecutableOnDisk(rootfsTarget, installedFile string) bool {
	info, err := statInRoot(rootfsTarget, installedFile, true)
	if err != nil {
		return os.IsPermission(err)
	}
	if info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func applyPackageNativeIdentity(component *core.Component, decoration packageDecoration) {
	if component == nil {
		return
	}
	if component.Supplier == "" {
		component.Supplier = firstNonEmpty(decoration.maintainer, decoration.vendor)
	}
}

func appendPackageProperties(properties core.Properties, decoration packageDecoration, opts enrichmentOptions) core.Properties {
	hasTrustMetadata := decoration.architecture != "" || decoration.origin != "" || decoration.source != "" || decoration.status != "" || decoration.vendor != ""
	if len(decoration.capabilities) == 0 && len(decoration.installedFiles) == 0 && len(decoration.installedCommands) == 0 && len(decoration.installedCommandPaths) == 0 && !hasTrustMetadata {
		return properties
	}
	additions := []core.Property{
		{Name: propertyCapabilityCount, Value: strconv.Itoa(len(decoration.capabilities))},
		{Name: propertyInstalledFileCount, Value: strconv.Itoa(len(decoration.installedFiles))},
		{Name: propertyInstalledCommandCount, Value: strconv.Itoa(len(decoration.installedCommands))},
		{Name: propertyPackageArchitecture, Value: decoration.architecture},
		{Name: propertyPackageOrigin, Value: decoration.origin},
		{Name: propertyPackageSource, Value: decoration.source},
		{Name: propertyPackageStatus, Value: decoration.status},
		{Name: propertyPackageVendor, Value: decoration.vendor},
	}
	if opts.includeCapabilities {
		for _, capability := range decoration.capabilities {
			additions = append(additions, core.Property{Name: propertyCapability, Value: capability})
		}
	}
	if opts.includeInstalledFiles {
		for _, installedFile := range decoration.installedFiles {
			additions = append(additions, core.Property{Name: propertyInstalledFile, Value: installedFile})
		}
		for _, ghostFile := range decoration.ghostInstalledFiles {
			additions = append(additions, core.Property{Name: propertyGhostInstalledFile, Value: ghostFile})
		}
	}
	if opts.includeInstalledCmds {
		for _, commandPath := range decoration.installedCommandPaths {
			additions = append(additions, core.Property{Name: propertyInstalledCommandPath, Value: commandPath})
		}
		for _, command := range decoration.installedCommands {
			additions = append(additions, core.Property{Name: propertyInstalledCommand, Value: command})
		}
	}
	properties = appendProperties(properties, additions...)
	sort.Sort(properties)
	return properties
}

// appendProperties adds the properties that are not present yet. Each call
// indexes the existing properties, so pass all additions together.
func appendProperties(properties core.Properties, additions ...core.Property) core.Properties {
	seen := make(map[string]struct{}, len(properties)+len(additions))
	for _, property := range properties {
		seen[property.Name+"\x00"+property.Value] = struct{}{}
	}
	for _, property := range additions {
		if property.Value == "" {
			continue
		}
		key := property.Name + "\x00" + property.Value
		if _, ok := seen[key]; ok {
			continue
		}
		properties = append(properties, property)
		seen[key] = struct{}{}
	}
	return properties
}

func propertyValue(properties core.Properties, name string) string {
	for _, property := range properties {
		if property.Name == name {
			return property.Value
		}
	}
	return ""
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	uniqueValues := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		uniqueValues = append(uniqueValues, trimmed)
	}
	sort.Strings(uniqueValues)
	if len(uniqueValues) == 0 {
		return nil
	}
	return uniqueValues
}

// packageDatabases holds the dpkg and rpm databases of a root filesystem.
type packageDatabases struct {
	rootfs string
	dpkg   []dpkgStanza
	// rpm has the packages of each database.
	rpm [][]*rpmdb.PackageInfo
}

func readPackageDatabases(rootfsTarget string) packageDatabases {
	return packageDatabases{
		rootfs: rootfsTarget,
		dpkg:   readDpkgStanzas(rootfsTarget),
		rpm:    readRPMDatabases(rootfsTarget),
	}
}

// collectPackageMetadata collects what the package databases of the root filesystem
// record about each package, by Trivy's package ID. It lists the installed files
// of the packages in needFiles only, and uses Trivy's list for the others.
func collectPackageMetadata(databases packageDatabases, opts enrichmentOptions, needFiles map[string]struct{}) map[string]packageDecoration {
	rootfsTarget := databases.rootfs
	metadataByPackage := make(map[string]packageDecoration)
	mergePackageMetadata(metadataByPackage, parseAPKPackageTrust(rootfsTarget))
	mergePackageMetadata(metadataByPackage, parseDPKGPackageTrust(rootfsTarget, databases.dpkg, needFiles))
	mergePackageMetadata(metadataByPackage, parseRPMDatabases(databases.rpm, opts, needFiles))
	if opts.includeCapabilities {
		mergePackageCapabilities(metadataByPackage, parseAPKCapabilities(rootfsTarget))
		mergePackageCapabilities(metadataByPackage, parseDPKGCapabilities(databases.dpkg))
	}
	return metadataByPackage
}

// mergePackageMetadata adds the packages of another database. Metadata that is
// already there wins, and the lists are joined.
func mergePackageMetadata(dst map[string]packageDecoration, src map[string]packageDecoration) {
	for pkgID, trustMetadata := range src {
		existing := dst[pkgID]
		existing.architecture = firstNonEmpty(existing.architecture, trustMetadata.architecture)
		existing.maintainer = firstNonEmpty(existing.maintainer, trustMetadata.maintainer)
		existing.origin = firstNonEmpty(existing.origin, trustMetadata.origin)
		existing.source = firstNonEmpty(existing.source, trustMetadata.source)
		existing.status = firstNonEmpty(existing.status, trustMetadata.status)
		existing.vendor = firstNonEmpty(existing.vendor, trustMetadata.vendor)
		existing.capabilities = append(existing.capabilities, trustMetadata.capabilities...)
		existing.installedFiles = append(existing.installedFiles, trustMetadata.installedFiles...)
		existing.ghostInstalledFiles = append(existing.ghostInstalledFiles, trustMetadata.ghostInstalledFiles...)
		dst[pkgID] = existing
	}
}

func mergePackageCapabilities(dst map[string]packageDecoration, src map[string][]string) {
	for pkgID, capabilities := range src {
		existing := dst[pkgID]
		existing.capabilities = append(existing.capabilities, capabilities...)
		dst[pkgID] = existing
	}
}

func parseAPKCapabilities(rootfsTarget string) map[string][]string {
	capabilitiesByPackage := make(map[string][]string)
	for _, dbPath := range apkDBPaths {
		data, ok := readRegularFile(rootfsTarget, dbPath)
		if !ok {
			continue
		}
		var currentName string
		var currentVersion string
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			if len(line) < 2 {
				currentName = ""
				currentVersion = ""
				continue
			}
			switch {
			case strings.HasPrefix(line, "P:"):
				currentName = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "V:"):
				currentVersion = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "p:") && currentName != "" && currentVersion != "":
				pkgID := fmt.Sprintf("%s@%s", currentName, currentVersion)
				for _, capability := range strings.Fields(line[2:]) {
					capability = trimVersionRequirement(capability)
					if capability != "" && capability != currentName {
						capabilitiesByPackage[pkgID] = append(capabilitiesByPackage[pkgID], capability)
					}
				}
			}
		}
	}
	return capabilitiesByPackage
}

func parseAPKPackageTrust(rootfsTarget string) map[string]packageDecoration {
	trustMetadataByPackage := make(map[string]packageDecoration)
	for _, dbPath := range apkDBPaths {
		data, ok := readRegularFile(rootfsTarget, dbPath)
		if !ok {
			continue
		}
		fromDB := make(map[string]packageDecoration)
		var currentName string
		var currentVersion string
		var current packageDecoration
		flush := func() {
			if currentName == "" || currentVersion == "" {
				return
			}
			fromDB[fmt.Sprintf("%s@%s", currentName, currentVersion)] = current
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			if len(line) < 2 {
				flush()
				currentName = ""
				currentVersion = ""
				current = packageDecoration{}
				continue
			}
			switch {
			case strings.HasPrefix(line, "P:"):
				currentName = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "V:"):
				currentVersion = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "A:"):
				current.architecture = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "m:"):
				current.maintainer = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "o:"):
				current.origin = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "S:"):
				current.source = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "s:"):
				current.status = strings.TrimSpace(line[2:])
			}
		}
		flush()
		mergePackageMetadata(trustMetadataByPackage, fromDB)
	}
	return trustMetadataByPackage
}

func parseDPKGCapabilities(stanzas []dpkgStanza) map[string][]string {
	capabilitiesByPackage := make(map[string][]string)
	for _, stanza := range stanzas {
		for _, capability := range splitDebianCapabilities(stanza.header.Get("Provides")) {
			if capability != stanza.name {
				capabilitiesByPackage[stanza.id] = append(capabilitiesByPackage[stanza.id], capability)
			}
		}
	}
	return capabilitiesByPackage
}

func parseDPKGPackageTrust(rootfsTarget string, stanzas []dpkgStanza, needFiles map[string]struct{}) map[string]packageDecoration {
	copies := make(map[string]int)
	for _, stanza := range stanzas {
		copies[stanza.id]++
	}

	trustMetadataByPackage := make(map[string]packageDecoration)
	budget := newFileListBudget()
	for _, stanza := range stanzas {
		header, name, pkgID := stanza.header, stanza.name, stanza.id
		// The file for a package below status.d has no status, for example, which
		// the status file may have.
		earlier := trustMetadataByPackage[pkgID]
		decoration := packageDecoration{
			architecture: firstNonEmpty(header.Get("Architecture"), earlier.architecture),
			maintainer:   firstNonEmpty(header.Get("Maintainer"), earlier.maintainer),
			origin:       firstNonEmpty(header.Get("Origin"), earlier.origin),
			source:       firstNonEmpty(header.Get("Source"), earlier.source),
			status:       firstNonEmpty(header.Get("Status"), earlier.status),
		}
		// A package that is installed for several architectures in the same
		// version has one ID, so Trivy reports one package, with the
		// architecture and the files of the last one. Its files are joined here.
		if _, listFiles := needFiles[pkgID]; listFiles || needFiles != nil && copies[pkgID] > 1 {
			decoration.installedFiles = append(earlier.installedFiles,
				dpkgPackageFiles(rootfsTarget, name, decoration.architecture, budget)...)
		}
		trustMetadataByPackage[pkgID] = decoration
	}
	return trustMetadataByPackage
}

// dpkgStanza is the entry of an installed package in a status file.
type dpkgStanza struct {
	header textproto.MIMEHeader
	name   string
	id     string
	// file counts the status files.
	file int
}

func (s dpkgStanza) dpkgPackage() dpkgPackage {
	return dpkgPackage{id: s.id, arch: s.header.Get("Architecture"), multiArch: s.header.Get("Multi-Arch")}
}

func readDpkgStanzas(rootfsTarget string) []dpkgStanza {
	var stanzas []dpkgStanza
	for file, statusPath := range dpkgStatusPaths(rootfsTarget) {
		data, ok := readRegularFile(rootfsTarget, statusPath)
		if !ok {
			if _, exists := regularFile(rootfsTarget, statusPath); exists {
				log.Warn("A dpkg database could not be read, its packages are missing",
					warningCode(warnDatabaseUnreadable), log.FilePath(statusPath))
			}
			continue
		}
		for _, header := range parseDebianControlHeaders(data) {
			name, version := header.Get("Package"), header.Get("Version")
			if name == "" || version == "" || !dpkgInstalled(header.Get("Status")) {
				continue
			}
			stanzas = append(stanzas, dpkgStanza{header: header, name: name, id: dpkgPackageID(name, version), file: file})
		}
	}
	return stanzas
}

// dpkgInstalled reports whether Trivy takes a package with this status to be
// installed. A removed package keeps its entry as long as it has conffiles.
func dpkgInstalled(status string) bool {
	fields := strings.Fields(status)
	return !slices.Contains(fields, "deinstall") && !slices.Contains(fields, "purge")
}

// dpkgPackageID returns the ID that Trivy's dpkg analyzer gives a package. It has
// the whole version, with the epoch and the Debian revision.
func dpkgPackageID(name, version string) string {
	return name + "@" + version
}

// dpkgStatusPaths returns the status files below the root filesystem: the one of
// dpkg, and the file for each package that distroless images have instead.
func dpkgStatusPaths(rootfsTarget string) []string {
	paths := []string{"var/lib/dpkg/status"}
	const statusDir = "var/lib/dpkg/status.d"
	hostPath, info, ok := unlinkedPath(rootfsTarget, statusDir)
	if !ok || !info.IsDir() {
		return paths
	}
	entries, err := os.ReadDir(hostPath)
	if err != nil {
		return paths
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && !strings.HasSuffix(entry.Name(), ".md5sums") {
			paths = append(paths, statusDir+"/"+entry.Name())
		}
	}
	return paths
}

func parseDebianControlHeaders(data []byte) []textproto.MIMEHeader {
	sections := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n")), "\n\n")
	headers := make([]textproto.MIMEHeader, 0, len(sections))
	for _, section := range sections {
		section = strings.TrimSpace(section)
		if section == "" {
			continue
		}
		header, err := textproto.NewReader(bufio.NewReader(strings.NewReader(section + "\n\n"))).ReadMIMEHeader()
		if err != nil {
			continue
		}
		headers = append(headers, header)
	}
	return headers
}

func splitDebianCapabilities(provides string) []string {
	var capabilities []string
	for _, part := range strings.Split(provides, ",") {
		for _, alt := range strings.Split(part, "|") {
			capability := trimVersionRequirement(strings.TrimSpace(alt))
			if capability != "" {
				capabilities = append(capabilities, capability)
			}
		}
	}
	return capabilities
}

func trimVersionRequirement(value string) string {
	if idx := strings.Index(value, " ("); idx >= 0 {
		value = value[:idx]
	}
	if idx := strings.IndexAny(value, "<>=~"); idx >= 0 {
		value = value[:idx]
	}
	value = strings.TrimSpace(value)
	value = strings.TrimSuffix(value, "(")
	value = strings.TrimSuffix(value, ")")
	return strings.TrimSpace(value)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}
