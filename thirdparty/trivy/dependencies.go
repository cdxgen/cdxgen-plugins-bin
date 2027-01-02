package main

// Dependencies between OS packages that Trivy does not report.
//
// Trivy takes the Depends field of dpkg by package name, and gives an rpm
// requirement one package that lists it among its provides. This leaves out
// Pre-Depends, the virtual packages of dpkg, requirements on a file of another
// rpm, and all but one provider of a capability. They are resolved here from the
// package databases, after the scan, and added to the graph that Trivy built.
// Nothing is taken out of it but the dependencies of packages on themselves.
//
// The databases come from the scanned image. One package can name a capability
// that thousands of others provide, so the number of lookups is limited.

import (
	"maps"
	"path"
	"slices"
	"strings"

	debversion "github.com/knqyf263/go-deb-version"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
)

const (
	// The packages of a large desktop need a tenth of these lookups.
	maxDependencyLookups = 500_000
	// No real version or nesting comes close to these.
	maxDebianVersionLength = 1024
	maxRichDepth           = 32
)

// dependencyGraph collects the dependencies of packages by ID.
type dependencyGraph struct {
	edges   map[string]map[string]struct{}
	lookups int
}

func newDependencyGraph() *dependencyGraph {
	return &dependencyGraph{edges: make(map[string]map[string]struct{}), lookups: maxDependencyLookups}
}

// spend takes lookups off the limit and reports whether there were enough left.
func (g *dependencyGraph) spend(lookups int) bool {
	g.lookups -= lookups
	return g.lookups >= 0
}

func (g *dependencyGraph) add(from, to string) {
	if from == to {
		return
	}
	if g.edges[from] == nil {
		g.edges[from] = make(map[string]struct{})
	}
	g.edges[from][to] = struct{}{}
}

// removeSelfDependencies drops the dependencies of packages on themselves. An apk
// package can need something that it provides, and Trivy reports that. The encoder
// would also take such a package to have a parent, and not link the operating
// system to it.
func removeSelfDependencies(results trivytypes.Results) {
	for _, result := range results {
		for i := range result.Packages {
			pkg := &result.Packages[i]
			pkgID := normalizePkgID(*pkg)
			pkg.DependsOn = slices.DeleteFunc(pkg.DependsOn, func(id string) bool { return id == pkgID })
		}
	}
}

// addMissingDependencies adds the dependencies between the reported OS packages
// that Trivy left out. They are added to the finished graph: the encoder links
// the operating system only to packages that nothing depends on, so giving them
// to it would remove links.
func addMissingDependencies(bom *core.BOM, results trivytypes.Results, databases packageDatabases) {
	graph := newDependencyGraph()
	graph.addDpkg(databases.dpkg)
	for _, packages := range databases.rpm {
		graph.addRPM(databases.rootfs, packages)
	}
	if graph.lookups < 0 {
		log.Warn("The package databases have too many dependencies, some are not reported", warningCode(warnDependenciesIncomplete))
	}

	osTypes := make(map[string]struct{})
	reported := make(map[string][]string)
	for _, result := range results {
		if result.Class != trivytypes.ClassOSPkg {
			continue
		}
		osTypes[string(result.Type)] = struct{}{}
		for _, pkg := range result.Packages {
			reported[normalizePkgID(pkg)] = pkg.DependsOn
		}
	}
	components := make(map[string]*core.Component, len(reported))
	for _, component := range bom.Components() {
		if _, ok := osTypes[propertyValue(component.Properties, core.PropertyPkgType)]; ok {
			components[propertyValue(component.Properties, core.PropertyPkgID)] = component
		}
	}
	for _, from := range slices.Sorted(maps.Keys(graph.edges)) {
		dependsOn, ok := reported[from]
		if !ok || components[from] == nil {
			continue
		}
		known := make(map[string]struct{}, len(dependsOn))
		for _, to := range dependsOn {
			known[to] = struct{}{}
		}
		for _, to := range slices.Sorted(maps.Keys(graph.edges[from])) {
			if _, ok := known[to]; !ok && components[to] != nil {
				bom.AddRelationship(components[from], components[to], core.RelationshipDependsOn)
			}
		}
	}
}

// dpkgPackage is an installed package as a dependency can name it.
type dpkgPackage struct {
	id        string
	arch      string
	multiArch string
}

// dpkgProvision is a virtual package, which has a version only when the Provides
// field gives one.
type dpkgProvision struct {
	pkg     dpkgPackage
	version *debversion.Version
}

// dpkgRelation is one alternative of a dependency, such as
// "python3:any (>= 3.11)", or one entry of Provides.
type dpkgRelation struct {
	name, arch, operator, version string
}

func parseDpkgRelation(text string) dpkgRelation {
	var relation dpkgRelation
	name, constraint, _ := strings.Cut(text, "(")
	relation.name, relation.arch, _ = strings.Cut(strings.TrimSpace(name), ":")
	constraint, _, _ = strings.Cut(constraint, ")")
	constraint = strings.TrimSpace(constraint)
	relation.version = strings.TrimSpace(strings.TrimLeft(constraint, "<=>"))
	relation.operator = strings.TrimSpace(strings.TrimSuffix(constraint, relation.version))
	return relation
}

// addDpkg adds the dependencies of Depends and Pre-Depends. As in Trivy, every
// installed alternative of "a | b" counts, and so does a package with the right
// name and the wrong version, which can only be an alternative that is not
// needed. Virtual packages follow the rules of dpkg.
func (g *dependencyGraph) addDpkg(stanzas []dpkgStanza) {
	installed := make(map[string][]dpkgPackage)
	provisions := make(map[string][]dpkgProvision)
	firstFile := make(map[string]int)
	for _, stanza := range stanzas {
		// A later file can have an outdated copy.
		if file, ok := firstFile[stanza.name]; ok && file != stanza.file {
			continue
		}
		firstFile[stanza.name] = stanza.file
		pkg := stanza.dpkgPackage()
		installed[stanza.name] = append(installed[stanza.name], pkg)
		for part := range strings.SplitSeq(stanza.header.Get("Provides"), ",") {
			relation := parseDpkgRelation(part)
			if relation.name == "" {
				continue
			}
			provision := dpkgProvision{pkg: pkg}
			if relation.version != "" {
				version, ok := parseDebianVersion(relation.version)
				if !ok {
					continue
				}
				provision.version = &version
			}
			provisions[relation.name] = append(provisions[relation.name], provision)
		}
	}

	for _, stanza := range stanzas {
		from := stanza.dpkgPackage()
		for _, field := range []string{"Pre-Depends", "Depends"} {
			alternatives := strings.FieldsFunc(stanza.header.Get(field), func(r rune) bool { return r == ',' || r == '|' })
			for _, alternative := range alternatives {
				relation := parseDpkgRelation(alternative)
				if !g.spend(len(installed[relation.name]) + len(provisions[relation.name])) {
					return
				}
				for _, pkg := range installed[relation.name] {
					if from.accepts(relation.arch, pkg) {
						g.add(from.id, pkg.id)
					}
				}
				if len(provisions[relation.name]) == 0 {
					continue
				}
				allows := relation.versionCheck()
				for _, provision := range provisions[relation.name] {
					if from.accepts(relation.arch, provision.pkg) && allows(provision.version) {
						g.add(from.id, provision.pkg.id)
					}
				}
			}
		}
	}
}

// accepts applies the architecture rules of dpkg to a dependency of p on pkg.
func (p dpkgPackage) accepts(qualifier string, pkg dpkgPackage) bool {
	sameArch := p.arch == pkg.arch || p.arch == "all" || pkg.arch == "all"
	switch qualifier {
	case "", "native":
		return sameArch || pkg.multiArch == "foreign"
	case "any":
		return sameArch || pkg.multiArch == "allowed"
	default:
		return pkg.arch == qualifier
	}
}

// versionCheck returns whether a virtual package of a version satisfies the
// relation. One without a version only does when no version is asked for.
func (r dpkgRelation) versionCheck() func(*debversion.Version) bool {
	if r.version == "" {
		return func(*debversion.Version) bool { return true }
	}
	wanted, ok := parseDebianVersion(r.version)
	return func(provided *debversion.Version) bool {
		if !ok || provided == nil {
			return false
		}
		order := provided.Compare(wanted)
		switch r.operator {
		case "<<":
			return order < 0
		case "<=", "<":
			return order <= 0
		case "=":
			return order == 0
		case ">=", ">":
			return order >= 0
		case ">>":
			return order > 0
		default:
			return false
		}
	}
}

func parseDebianVersion(text string) (debversion.Version, bool) {
	if len(text) > maxDebianVersionLength {
		return debversion.Version{}, false
	}
	version, err := debversion.NewVersion(text)
	return version, err == nil
}

// rpmResolver finds the packages of one rpm database that satisfy a requirement.
// It stands for a package by its index. The versions of requirements and provides
// are not looked at: go-rpmdb does not read them, and rpm installs a package only
// when they fit.
type rpmResolver struct {
	graph     *dependencyGraph
	providers map[string][]int
	// owners has the packages of each required file.
	owners map[fileKey][]int
	dirs   *fileDirectories
}

// addRPM adds the dependencies between the packages of one rpm database. All
// providers of a capability count, as in "rpm -q --whatprovides".
func (g *dependencyGraph) addRPM(rootfs *rootFilesystem, packages []*rpmdb.PackageInfo) {
	resolver := rpmResolver{
		graph:     g,
		providers: make(map[string][]int),
		dirs:      &fileDirectories{rootfs: rootfs, numbers: make(map[string]int), resolved: make(map[string]int)},
	}
	for i, pkg := range packages {
		for _, capability := range pkg.Provides {
			resolver.providers[capability] = appendIndex(resolver.providers[capability], i)
		}
	}
	resolver.findOwners(packages)

	for i, pkg := range packages {
		from := rpmPackageID(pkg)
		seen := make(map[string]struct{}, len(pkg.Requires))
		for _, requirement := range pkg.Requires {
			if _, ok := seen[requirement]; ok {
				continue
			}
			seen[requirement] = struct{}{}
			for _, provider := range resolver.resolve(requirement) {
				if provider != i {
					g.add(from, rpmPackageID(packages[provider]))
				}
			}
			if g.lookups < 0 {
				return
			}
		}
	}
}

// appendIndex adds an index to a sorted list that may end in it already.
func appendIndex(indexes []int, i int) []int {
	if len(indexes) > 0 && indexes[len(indexes)-1] == i {
		return indexes
	}
	return append(indexes, i)
}

// findOwners looks for the packages that own a required file. The path of the
// requirement and that of the package can lead to the same file through
// different directories, such as /bin and /usr/bin.
func (r *rpmResolver) findOwners(packages []*rpmdb.PackageInfo) {
	required := make(map[fileKey]struct{})
	names := make(map[string]struct{})
	for _, pkg := range packages {
		for _, requirement := range pkg.Requires {
			paths := []string{requirement}
			if strings.HasPrefix(requirement, "(") {
				paths = strings.Fields(requirement)
			}
			for _, file := range paths {
				if file = strings.Trim(file, "()"); !strings.HasPrefix(file, "/") {
					continue
				}
				if key, ok := r.dirs.file(file); ok {
					required[key] = struct{}{}
					names[key.name] = struct{}{}
				}
			}
		}
	}
	r.owners = make(map[fileKey][]int, len(required))
	if len(required) == 0 {
		return
	}
	for i, pkg := range packages {
		if len(pkg.DirIndexes) != len(pkg.BaseNames) {
			continue
		}
		// A header has each directory once, for any number of files.
		const unknown, unusable = 0, -1
		directories := make([]int, len(pkg.DirNames))
		for j, name := range pkg.BaseNames {
			if _, ok := names[name]; !ok {
				continue
			}
			dirIndex := int(pkg.DirIndexes[j])
			if dirIndex < 0 || dirIndex >= len(pkg.DirNames) {
				break
			}
			if directories[dirIndex] == unknown {
				directories[dirIndex] = unusable
				if number, ok := r.dirs.directory(pkg.DirNames[dirIndex]); ok {
					directories[dirIndex] = number + 1
				}
			}
			if directories[dirIndex] == unusable {
				continue
			}
			file := fileKey{directories[dirIndex] - 1, name}
			if _, ok := required[file]; ok {
				r.owners[file] = appendIndex(r.owners[file], i)
			}
		}
	}
}

// resolve returns the sorted packages that a requirement leads to.
func (r *rpmResolver) resolve(requirement string) []int {
	if strings.HasPrefix(requirement, "(") {
		parser := richParser{resolver: r, rest: requirement}
		packages, _ := parser.operand(0)
		if parser.failed || strings.TrimSpace(parser.rest) != "" {
			return nil
		}
		return packages
	}
	packages := r.providers[requirement]
	if strings.HasPrefix(requirement, "/") {
		if file, ok := r.dirs.file(requirement); ok {
			packages = r.union(packages, r.owners[file])
		}
	}
	if !r.graph.spend(len(packages)) {
		return nil
	}
	return packages
}

func (r *rpmResolver) union(a, b []int) []int {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	if !r.graph.spend(len(a) + len(b)) {
		return nil
	}
	merged := slices.Concat(a, b)
	slices.Sort(merged)
	return slices.Compact(merged)
}

// richParser evaluates a rich dependency such as "(a >= 1 if (b or c))". Each
// operand yields the packages that satisfy it, and whether it is satisfied. The
// packages of a condition are not dependencies.
type richParser struct {
	resolver *rpmResolver
	rest     string
	failed   bool
}

func (p *richParser) operand(depth int) ([]int, bool) {
	p.rest = strings.TrimLeft(p.rest, " ")
	if !strings.HasPrefix(p.rest, "(") {
		name := p.word()
		if name == "" || p.failed {
			p.failed = true
			return nil, false
		}
		if p.rest = strings.TrimLeft(p.rest, " "); p.rest != "" && strings.ContainsRune("<=>", rune(p.rest[0])) {
			p.word()
			p.word()
		}
		packages := p.resolver.resolve(name)
		return packages, len(packages) > 0
	}
	if depth == maxRichDepth {
		p.failed = true
		return nil, false
	}
	p.rest = p.rest[1:]
	packages, satisfied := p.operand(depth + 1)
	for !p.failed {
		p.rest = strings.TrimLeft(p.rest, " ")
		if strings.HasPrefix(p.rest, ")") {
			p.rest = p.rest[1:]
			return packages, satisfied
		}
		operator := p.word()
		right, rightSatisfied := p.operand(depth + 1)
		if p.failed || !p.resolver.graph.spend(len(packages)+len(right)) {
			break
		}
		contains := func(i int) bool {
			_, found := slices.BinarySearch(right, i)
			return found
		}
		switch operator {
		case "and":
			packages, satisfied = p.resolver.union(packages, right), satisfied && rightSatisfied
		case "or":
			packages, satisfied = p.resolver.union(packages, right), satisfied || rightSatisfied
		case "with":
			packages = slices.DeleteFunc(slices.Clone(packages), func(i int) bool { return !contains(i) })
			satisfied = len(packages) > 0
		case "without":
			packages = slices.DeleteFunc(slices.Clone(packages), contains)
			satisfied = len(packages) > 0
		case "if", "unless":
			var otherwise []int
			otherwiseSatisfied := true
			if p.rest = strings.TrimLeft(p.rest, " "); strings.HasPrefix(p.rest, "else ") {
				p.word()
				otherwise, otherwiseSatisfied = p.operand(depth + 1)
			}
			if rightSatisfied != (operator == "if") {
				packages, satisfied = otherwise, otherwiseSatisfied
			}
		default:
			p.failed = true
		}
	}
	p.failed = true
	return nil, false
}

// word reads up to a space or a closing parenthesis that has no opening one in
// the word: "libc.so.6()(64bit)" is a single word.
func (p *richParser) word() string {
	p.rest = strings.TrimLeft(p.rest, " ")
	open := 0
	end := strings.IndexFunc(p.rest, func(r rune) bool {
		switch r {
		case '(':
			open++
		case ')':
			open--
		}
		return r == ' ' || open < 0
	})
	if end < 0 {
		// Every rich dependency ends in a parenthesis.
		p.failed = true
		return ""
	}
	word := p.rest[:end]
	p.rest = p.rest[end:]
	return word
}

// fileDirectories numbers the directories of files by the directory that they
// lead to, so that the files of two paths can be compared without the paths.
type fileDirectories struct {
	rootfs *rootFilesystem
	// numbers has the directories as the databases write them, and resolved the
	// same ones without symbolic links.
	numbers  map[string]int
	resolved map[string]int
}

// fileKey is a file by the number of its directory and its name.
type fileKey struct {
	directory int
	name      string
}

// directory returns the number of a directory, or of the path itself when it does
// not exist. No file is in a directory with a longer path than Linux allows.
func (d *fileDirectories) directory(name string) (int, bool) {
	if len(name) > maxListedPathLength {
		return 0, false
	}
	number, ok := d.numbers[name]
	if !ok {
		target := path.Clean("/" + name)
		if resolved, _, err := d.rootfs.stat(target, true); err == nil {
			target = "/" + resolved
		}
		if number, ok = d.resolved[target]; !ok {
			number = len(d.resolved)
			d.resolved[target] = number
		}
		d.numbers[name] = number
	}
	return number, true
}

func (d *fileDirectories) file(name string) (fileKey, bool) {
	if len(name) > maxListedPathLength {
		return fileKey{}, false
	}
	dir, base := path.Split(path.Clean(name))
	number, ok := d.directory(dir)
	return fileKey{number, base}, ok
}
