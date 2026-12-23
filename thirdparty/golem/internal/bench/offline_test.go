package bench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An offline run must not clone a remote fixture it does not have.
func TestOfflineRunSkipsUncachedRemoteFixture(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "manifest.json")
	content := `{"fixtures":[{"name":"remote","type":"remote","tier":"quick","repo":"https://cdxcanary.corp.invalid/r.git","commit":"0000000000000000000000000000000000000000","matrix":[{"label":"a"}]}]}`
	if err := os.WriteFile(manifest, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	cache := filepath.Join(root, "cache")
	results, err := Run(Options{ManifestPath: manifest, CacheDir: cache, Offline: true, Log: &log})
	if err != nil || len(results) != 0 {
		t.Fatalf("results = %v, err = %v", results, err)
	}
	if !strings.Contains(log.String(), "offline and not in the fixture cache") {
		t.Errorf("log = %q", log.String())
	}
	if _, err := os.Stat(filepath.Join(cache, "remote")); !os.IsNotExist(err) {
		t.Errorf("the offline run touched the fixture cache: %v", err)
	}
}
