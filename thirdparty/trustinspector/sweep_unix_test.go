//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The sweep follows no symlink, so link cycles end, and opens neither FIFOs
// nor what it may not read.
func TestSweepSkipsLinksFIFOsAndUnreadable(t *testing.T) {
	root := t.TempDir()
	writeFileRel(t, root, "srv/a/leaf.crt", fixture(t, "demo-leaf.crt"))
	writeFileRel(t, root, "srv/locked/leaf.crt", fixture(t, "demo-leaf.crt"))
	writeFileRel(t, root, "srv/closed.crt", fixture(t, "demo-leaf.crt"))
	writeFileRel(t, root, "srv/b/placeholder", nil)
	for target, link := range map[string]string{"../b": "srv/a/to-b", "../a": "srv/b/to-a", "a/leaf.crt": "srv/link.crt"} {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"srv/trap.pem", "srv/trap"} {
		if err := syscall.Mkfifo(filepath.Join(root, filepath.FromSlash(name)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	locked, closed := filepath.Join(root, "srv", "locked"), filepath.Join(root, "srv", "closed.crt")
	for _, name := range []string{locked, closed} {
		if err := os.Chmod(name, 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	materials, _ := scanAll(t, root, scanOptions{})
	got := sourceTypesByPath(materials)
	if _, ok := got["/srv/a/leaf.crt"]; !ok || (os.Getuid() != 0 && len(got) != 1) {
		t.Fatalf("paths %v", got)
	}
}
