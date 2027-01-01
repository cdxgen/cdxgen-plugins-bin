package analyzer

import (
	"slices"
	"testing"
)

// Windows finds a variable whatever the case of its name, and so does the go
// command that the load runs.
func TestEnvironmentNamesIgnoreCase(t *testing.T) {
	environ := []string{`=C:=C:\src`, "cgo_enabled=1", "Cgo_LdFlags_Allow=.*", "GoDebug=cgocheck=0"}
	if got := cgoEnabledFor(environ); got != "" {
		t.Errorf("cgoEnabledFor = %q, although the analyst set cgo_enabled", got)
	}
	if got := cgoEnvOverrideNames(environ); !slices.Equal(got, []string{"CGO_LDFLAGS_ALLOW"}) {
		t.Errorf("override names = %v", got)
	}
	if !gocheckDisabledInEnv(environ) {
		t.Error("the GoDebug setting was not read")
	}
	env := withEnv(environ, "CGO_ENABLED", "0")
	if want := append([]string{environ[0]}, environ[2], environ[3], "CGO_ENABLED=0"); !slices.Equal(env, want) {
		t.Errorf("withEnv = %q, want %q", env, want)
	}
}

// A GOMODCACHE written with forward slashes still holds the sources of the
// load, whose names have backslashes.
func TestModuleCacheWithForwardSlashesIsReportable(t *testing.T) {
	a := &Analyzer{options: Options{Dir: `C:\src\app`}, modcache: cleanedDir("D:/cache/mod/")}
	if !a.reportableSource(`D:\cache\mod\example.com\x@v1.0.0\x.go`) {
		t.Errorf("a source in the module cache %s is left out of the report", a.modcache)
	}
}
