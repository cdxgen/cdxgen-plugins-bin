package analyzer

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOfflineEnv(t *testing.T) {
	t.Setenv("GOENV", "off")
	base := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "GOENV=off",
		"GOPROXY=https://proxy.corp.invalid", "GONOPROXY=cdxcanary.corp.invalid", "GOSUMDB=sum.golang.org",
		"GOTOOLCHAIN=auto", "GOPACKAGESDRIVER=/bin/driver", "GOVCS=*:all",
		"GOPRIVATE=cdxcanary.corp.invalid", "GOFLAGS=-mod=mod -tags=a",
	}
	env := OfflineEnv(t.TempDir(), slices.Clone(base))
	for key, want := range map[string]string{
		"GOPROXY": "off", "GONOPROXY": "none", "GOSUMDB": "off", "GOVCS": "*:off",
		"GOTOOLCHAIN": "local", "GOPACKAGESDRIVER": "off", "GOFLAGS": "-tags=a",
		"GOPRIVATE": "cdxcanary.corp.invalid",
	} {
		if got := lookupEnv(env, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestOfflineEnvReadsGoFlagsFromGoEnvFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(file, []byte("GOFLAGS=-mod=mod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := OfflineEnv(t.TempDir(), []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "GOENV=" + file, "GOFLAGS="})
	if got := lookupEnv(env, "GOFLAGS"); got != " " {
		t.Errorf("GOFLAGS = %q, want a single space, which hides the file's value", got)
	}
}

func TestWithoutModMod(t *testing.T) {
	for _, test := range []struct {
		in, want string
		removed  bool
	}{
		{"", " ", false},
		{"-mod=vendor", "-mod=vendor", false},
		{"-mod=mod", " ", true},
		{"--mod=mod -trimpath", "-trimpath", true},
		{`'-mod=mod' "-ldflags=-X a=b c"`, `"-ldflags=-X a=b c"`, true},
	} {
		got, removed := withoutModMod(test.in)
		if removed != test.removed || removed && got != test.want {
			t.Errorf("withoutModMod(%q) = %q, %v", test.in, got, removed)
		}
	}
}

// Without --offline the module download settings reach the go command as the
// analyst wrote them.
func TestLoadEnvKeepsModuleDownloadSettings(t *testing.T) {
	settings := map[string]string{
		"GOPROXY": "https://proxy.corp.invalid,direct", "GOPRIVATE": "cdxcanary.corp.invalid",
		"GONOPROXY": "cdxcanary.corp.invalid/a", "GONOSUMDB": "cdxcanary.corp.invalid/b",
		"GOSUMDB": "off", "GOVCS": "public:git", "GOFLAGS": "-mod=mod",
	}
	for key, value := range settings {
		t.Setenv(key, value)
	}
	env, err := effectiveLoadEnv([]string{"GOARCH=arm64"}, "0")
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range settings {
		if got := lookupEnv(env, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	env, err = effectiveLoadEnv([]string{"GOPROXY=off", "GOPRIVATE=x.corp.invalid"}, "0")
	if err != nil {
		t.Fatal(err)
	}
	if lookupEnv(env, "GOPROXY") != "off" || lookupEnv(env, "GOPRIVATE") != "x.corp.invalid" {
		t.Error("the option did not win over the process environment")
	}
}
