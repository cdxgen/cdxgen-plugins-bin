package overlay

import (
	"path/filepath"
	"strings"
	"testing"
)

// The go command compares overlay paths as text, so an entry must take the
// spelling of the analysed directory, and a path without a drive is below the
// root of the drive in use.
func TestReplacedPathOnWindows(t *testing.T) {
	dir := t.TempDir()
	volume := filepath.VolumeName(dir)
	target := filepath.Join(dir, "sub", "main.go")
	for _, name := range []string{
		"sub/main.go",
		target,
		filepath.ToSlash(target),
		strings.ToLower(volume) + target[len(volume):],
		target[len(volume):],
	} {
		if got := replacedPath(name, dir); got != target {
			t.Errorf("replacedPath(%q) = %q, want %q", name, got, target)
		}
	}
	if got, want := absolute("/gen/x.go", dir), volume+`\gen\x.go`; got != want {
		t.Errorf("absolute = %q, want %q", got, want)
	}
}
