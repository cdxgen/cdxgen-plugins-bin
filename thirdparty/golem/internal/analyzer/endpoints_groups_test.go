package analyzer

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestRouteGroupPrefixes holds that a route registered on a group is reported
// under the group's prefix, however the group is named.
func TestRouteGroupPrefixes(t *testing.T) {
	report, err := Analyze(Options{Dir: filepath.Join("..", "..", "testdata", "routegroups"), IncludeLocal: true, CallGraphMode: "none", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, endpoint := range report.APIEndpoints {
		if endpoint.Kind == "http-route" {
			got = append(got, "/"+strings.TrimPrefix(endpoint.Path, "/"))
		}
	}
	slices.Sort(got)
	want := []string{
		"/chi-root", "/chi-route/a", "/chi-route/d", "/chi-route/e", "/chi-route/inner/b", "/chi-route/inner/c",
		"/echo-chain/a", "/echo-nested/inner/b", "/echo-root", "/echo-var/c",
		"/fiber-chain/a", "/fiber-nested/inner/b", "/fiber-root", "/fiber-route/d", "/fiber-route/inner/e", "/fiber-var/c",
		"/gin-chain/a", "/gin-nested/inner/b", "/gin-root", "/gin-var/c", "/gin-var/deep/d", "/gin-var/more",
	}
	if !slices.Equal(got, want) {
		t.Errorf("routes %v, want %v", got, want)
	}
}
