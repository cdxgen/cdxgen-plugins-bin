package analyzer

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/overlay"
)

// InvalidOptionError marks an option value that cannot be used, as opposed to
// an analysis that failed. The command line reports it as a usage error.
type InvalidOptionError struct{ err error }

func (e *InvalidOptionError) Error() string { return e.err.Error() }
func (e *InvalidOptionError) Unwrap() error { return e.err }

// resolveBuildSettings checks ModFlag and reads Overlay. It runs once for the
// analysis directory; the loads of several modules share the parsed overlay,
// whose relative paths therefore all start at the analysis directory.
func resolveBuildSettings(options *Options, absDir string) error {
	switch options.ModFlag {
	case "", "vendor", "readonly":
	case "mod":
		if options.Offline {
			return &InvalidOptionError{errors.New("--mod mod resolves modules over the network and cannot be used with --offline")}
		}
	default:
		return &InvalidOptionError{fmt.Errorf("unsupported mod %q: expected vendor, readonly, or mod", options.ModFlag)}
	}
	if options.Overlay == "" || options.overlay != nil {
		return nil
	}
	path, err := filepath.Abs(options.Overlay)
	if err != nil {
		return err
	}
	files, err := overlay.Load(path, absDir)
	if err != nil {
		return &InvalidOptionError{fmt.Errorf("--overlay %s: %w", options.Overlay, err)}
	}
	if files.ReplacesWithin(goEnvValue(absDir, nil, "GOMODCACHE")) {
		return &InvalidOptionError{fmt.Errorf("--overlay %s: it replaces a file of the module cache, which the go command refuses; vendor the module and replace the vendored file", options.Overlay)}
	}
	options.overlay = files
	options.overlayName = filepath.Base(path)
	if root, file := resolvedPath(absDir), resolvedPath(path); isWithin(root, file) {
		if rel, err := filepath.Rel(root, file); err == nil {
			options.overlayName = filepath.ToSlash(rel)
		}
	}
	return nil
}

// buildFlags returns the flags every go command of the load runs with.
// overlayPath is the overlay file written for the go command, if there is one.
func buildFlags(options Options, overlayPath string) []string {
	var flags []string
	if len(options.BuildTags) > 0 {
		flags = append(flags, "-tags="+strings.Join(options.BuildTags, ","))
	}
	if options.ModFlag != "" {
		flags = append(flags, "-mod="+options.ModFlag)
	}
	if overlayPath != "" {
		flags = append(flags, "-overlay="+overlayPath)
	}
	return flags
}

// loadPackages loads the patterns under the overlay of the options.
//
// The overlay is given twice. go/packages parses the files itself, and only
// Config.Overlay makes it parse the replaced content and not the file on disk.
// Config.Overlay cannot remove a file, so the go command also gets the overlay
// as a build flag, which go/packages places after its own -overlay flag and
// which therefore wins.
func loadPackages(cfg *packages.Config, options Options) ([]*packages.Package, error) {
	overlayPath := ""
	if options.overlay != nil {
		path, cleanup, err := options.overlay.WriteTemp()
		if err != nil {
			return nil, err
		}
		defer cleanup()
		overlayPath = path
		cfg.Overlay = options.overlay.Contents()
	}
	cfg.BuildFlags = buildFlags(options, overlayPath)
	return packages.Load(cfg, options.Patterns...)
}

// hasBuildSettings reports whether the options name the build themselves.
func hasBuildSettings(options Options) bool {
	if options.Overlay != "" || options.ModFlag != "" || len(options.BuildTags) > 0 {
		return true
	}
	return lookupEnv(options.Env, "GOEXPERIMENT") != ""
}

// loadAnswered reports whether the go command resolved every package the load
// asked for and named its module. A type error does not count against it: the
// package and its imports were found, and a missing import is an error of the
// list itself. A package outside the standard library has no module when the
// load ran without modules, or for files that were named one by one.
func (a *Analyzer) loadAnswered(pkgs []*packages.Package, loadErr error) bool {
	answered := loadErr == nil
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		testMain := a.options.Tests && pkg.Name == "main" && strings.HasSuffix(pkg.PkgPath, ".test")
		if pkg.Module == nil && !testMain && !a.standardByPath[pkg.PkgPath] {
			answered = false
		}
		for _, packageError := range pkg.Errors {
			if packageError.Kind != packages.TypeError {
				answered = false
			}
		}
	})
	return answered
}
