package analyzer

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/tools/go/packages"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
)

// The values of runtime.networkMode in a report.
const (
	NetworkModeDefault = "default"
	NetworkModeOffline = "offline"
)

// offlineSettings stop the go command from using the network. GOPROXY=off
// alone is not enough: a module matching GONOPROXY, which defaults to
// GOPRIVATE, is fetched from its repository without asking the proxy, so
// GONOPROXY names nothing and GOVCS forbids every version control tool.
// GOTOOLCHAIN=local keeps the go command from downloading a newer toolchain,
// and GOPACKAGESDRIVER=off keeps go/packages from handing the load to an
// external program. A variable set here wins over the file GOENV names.
var offlineSettings = []string{
	"GOPROXY=off",
	"GONOPROXY=none",
	"GOSUMDB=off",
	"GOVCS=*:off",
	"GOTOOLCHAIN=local",
	"GOPACKAGESDRIVER=off",
}

// OfflineEnv returns a copy of env, or of the process environment when env is
// nil, under which the go commands run in dir make no network request. The
// process environment is not changed.
//
// -mod=mod is taken out of GOFLAGS, wherever GOFLAGS comes from, because it
// makes the go command ignore a vendor directory and resolve modules the
// go.mod does not list.
func OfflineEnv(dir string, env []string) []string {
	if env == nil {
		env = os.Environ()
	}
	for _, setting := range offlineSettings {
		key, value, _ := strings.Cut(setting, "=")
		env = withEnv(env, key, value)
	}
	// Asked of the go command, so that a value from the GOENV file counts.
	goflags := goEnvValue(dir, env, "GOFLAGS")
	if kept, removed := withoutModMod(goflags); removed {
		env = withEnv(env, "GOFLAGS", kept)
	}
	return env
}

// goEnvValue returns the value the go command run in dir under env gives to
// name, or "" when it cannot be asked.
func goEnvValue(dir string, env []string, name string) string {
	cmd := exec.Command("go", "env", name)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(out), "\r\n")
}

// inModuleCache reports whether cache holds the source of path@version.
func inModuleCache(cache, requirement string) bool {
	path, version, ok := strings.Cut(requirement, "@")
	if !ok || cache == "" {
		return false
	}
	escapedPath, pathErr := module.EscapePath(path)
	escapedVersion, versionErr := module.EscapeVersion(version)
	if pathErr != nil || versionErr != nil {
		return false
	}
	_, err := os.Stat(filepath.Join(cache, filepath.FromSlash(escapedPath)+"@"+escapedVersion))
	return err == nil
}

func lookupEnv(env []string, key string) string {
	value := ""
	for _, entry := range env {
		if name, v, _ := strings.Cut(entry, "="); name == key {
			value = v
		}
	}
	return value
}

// goflagPattern matches one GOFLAGS entry, which may be quoted as a whole.
var goflagPattern = regexp.MustCompile(`'[^']*'|"[^"]*"|\S+`)

// withoutModMod removes -mod=mod from a GOFLAGS value. An empty result is
// returned as a single space: the go command reads an empty variable as unset
// and would take GOFLAGS from the GOENV file instead.
func withoutModMod(goflags string) (string, bool) {
	var kept []string
	removed := false
	for _, entry := range goflagPattern.FindAllString(goflags, -1) {
		switch strings.Trim(entry, `'"`) {
		case "-mod=mod", "--mod=mod":
			removed = true
		default:
			kept = append(kept, entry)
		}
	}
	if len(kept) == 0 {
		return " ", removed
	}
	return strings.Join(kept, " "), removed
}

const proxyOffMessage = "module lookup disabled by GOPROXY=off"

// Without a go.sum line for a module, the go command reports that instead,
// whether or not the module cache holds the module.
const missingSumMessage = "missing go.sum entry"

// missingModulePattern matches the go command's errors that name the module
// it would have had to download.
var missingModulePattern = regexp.MustCompile(`([^\s:@(]+)@(v[0-9A-Za-z.+\-]+)(?:/go\.mod)?:[^\n]*?` + regexp.QuoteMeta(proxyOffMessage))

// missingModuleDiagnostics names the modules an offline load needed and did
// not find in the module cache, one diagnostic each.
func missingModuleDiagnostics(dir string, env []string, files *overlay.Files, pkgs []*packages.Package, loadErr error) []model.Diagnostic {
	missing := map[string]bool{}
	var unnamed, unsummed []string
	named := func(message string) bool {
		matches := missingModulePattern.FindAllStringSubmatch(message, -1)
		for _, match := range matches {
			missing[match[1]+"@"+match[2]] = true
		}
		return len(matches) > 0
	}
	if loadErr != nil {
		named(loadErr.Error())
	}
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		for _, packageError := range pkg.Errors {
			// The package that could not be found has no files; a package
			// that only imports it repeats the message in a type error.
			switch {
			case strings.Contains(packageError.Msg, proxyOffMessage):
				if !named(packageError.Msg) && len(pkg.GoFiles) == 0 {
					unnamed = append(unnamed, pkg.PkgPath)
				}
			case strings.Contains(packageError.Msg, missingSumMessage) && len(pkg.GoFiles) == 0:
				unsummed = append(unsummed, pkg.PkgPath)
			}
		}
	})
	if len(unnamed)+len(unsummed) > 0 {
		requirements := moduleRequirements(dir, files)
		for _, path := range unnamed {
			missing[requirementProviding(requirements, path)] = true
		}
		cache := goEnvValue(dir, env, "GOMODCACHE")
		for _, path := range unsummed {
			if requirement := requirementProviding(requirements, path); !inModuleCache(cache, requirement) {
				missing[requirement] = true
			}
		}
	}
	names := make([]string, 0, len(missing))
	for name := range missing {
		names = append(names, name)
	}
	sort.Strings(names)
	diagnostics := make([]model.Diagnostic, 0, len(names))
	for _, name := range names {
		diagnostics = append(diagnostics, model.Diagnostic{
			Kind:    "missing-module",
			Message: fmt.Sprintf("%s is not in the module cache, and offline mode does not download it", name),
		})
	}
	return diagnostics
}

// moduleRequirements maps each module required by the go.mod that applies to
// dir, or by the modules of its go.work, to the path@version the go command
// would download for it.
func moduleRequirements(dir string, files *overlay.Files) map[string]string {
	var goMods []string
	if path := enclosingFile(dir, "go.mod", files); path != "" {
		goMods = append(goMods, path)
	}
	if path := enclosingFile(dir, "go.work", files); path != "" {
		for _, used := range readWorkspace(path, files).uses {
			goMods = append(goMods, filepath.Join(used, "go.mod"))
		}
	}
	requirements := map[string]string{}
	for _, path := range goMods {
		data, err := files.ReadFile(path)
		if err != nil {
			continue
		}
		file, err := modfile.Parse(path, data, nil)
		if err != nil {
			continue
		}
		for _, require := range file.Require {
			requirements[require.Mod.Path] = require.Mod.Path + "@" + require.Mod.Version
		}
		for _, replace := range file.Replace {
			if _, ok := requirements[replace.Old.Path]; ok && replace.New.Version != "" {
				requirements[replace.Old.Path] = replace.New.Path + "@" + replace.New.Version
			}
		}
	}
	return requirements
}

// requirementProviding returns the requirement with the longest module path
// that is a prefix of the package path, or the package path when none is.
func requirementProviding(requirements map[string]string, packagePath string) string {
	for prefix := packagePath; prefix != "." && prefix != "/"; prefix = filepath.ToSlash(filepath.Dir(prefix)) {
		if module, ok := requirements[prefix]; ok {
			return module
		}
	}
	return "the module providing package " + packagePath
}
