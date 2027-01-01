package native

import (
	"slices"
	"testing"
)

// A flag without a drive letter, such as -L/opt/lib, still leaves the module.
func TestRootedFlagPathEscapesTheModule(t *testing.T) {
	in := CgoValuesInput{ModuleRoot: `C:\src\app`, SrcDir: `C:\src\app\native`}
	for token, want := range map[string][]string{
		"-L/opt/lib":                  {CategoryPathEscape},
		`-LC:\opt\lib`:                {CategoryPathEscape},
		"-L/src/app/lib":              {CategoryPathEscape, CategoryModulePath},
		"-Llib":                       {CategoryModulePath},
		"-L${SRCDIR}/lib":             {CategoryModulePath},
		"-Wl,-rpath,/usr/local/lib":   {CategoryPathEscape},
		`-Wl,-rpath,\\server\libs`:    {CategoryPathEscape},
		"-Wl,-rpath,$ORIGIN/../libs/": {CategoryPathEscape, CategoryModulePath},
	} {
		risks := ClassifyCgoValues("LDFLAGS", []string{token}, in)
		if len(risks) != 1 || !slices.Equal(risks[0].Categories, want) {
			t.Errorf("%s: risks = %+v, want the categories %v", token, risks, want)
		}
	}
}
