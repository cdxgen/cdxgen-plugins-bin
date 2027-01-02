//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func linkTree(t *testing.T, links map[string]string) (string, *linkResolver) {
	t.Helper()
	target := t.TempDir()
	for link, to := range links {
		name := filepath.Join(target, link)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, name); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	resolver := newLinkResolver(root)
	return target, &resolver
}

// The links behind another link used to be followed again for each file.
func TestChainedLinksAreFollowedOnce(t *testing.T) {
	const chain, count = 38, 1000
	links := map[string]string{}
	for i := range chain {
		links[fmt.Sprint("l", i)] = "/" + strings.Repeat("a/../", 150) + fmt.Sprint("l", i+1)
	}
	for i := range count {
		links[fmt.Sprintf("certs/%d.pem", i)] = "/l0"
	}
	target, resolver := linkTree(t, links)
	writeFileRel(t, target, fmt.Sprint("l", chain), []byte("x"))
	writeFileRel(t, target, "a/file", nil)
	for i := range count {
		if name, ok := resolver.regularFile(fmt.Sprintf("certs/%d.pem", i)); !ok || name != "l38" {
			t.Fatalf("link %d leads to %q, %v", i, name, ok)
		}
	}
	if used, once := maxLinkLookups-resolver.lookups, chain*(2*150+2); used > once+5*count {
		t.Errorf("%d lookups for %d links", used, count)
	}
}

// The order of the lookups must not matter for the limit on links.
func TestLinkHopLimit(t *testing.T) {
	const last = 60
	links := map[string]string{"l1": "file"}
	for i := 2; i <= last; i++ {
		links[fmt.Sprint("l", i)] = fmt.Sprint("l", i-1)
	}
	target, up := linkTree(t, links)
	writeFileRel(t, target, "file", []byte("x"))
	down := newLinkResolver(up.root)
	check := func(resolver *linkResolver, i int) {
		t.Helper()
		_, _, err := resolver.resolve("", fmt.Sprint("l", i), 0)
		if i <= maxLinkHops && err != nil || i > maxLinkHops && !errors.Is(err, errTooManyLinks) {
			t.Errorf("%d links: %v", i, err)
		}
	}
	for i := 1; i <= last; i++ {
		check(up, i)
		check(&down, last+1-i)
	}
}

func TestLinkLookupLimit(t *testing.T) {
	target, resolver := linkTree(t, map[string]string{"link": strings.Repeat("./", 200) + "file"})
	writeFileRel(t, target, "file", []byte("x"))
	resolver.lookups = 100
	if _, ok := resolver.regularFile("link"); ok || !resolver.exhausted() {
		t.Errorf("found with %d lookups left", resolver.lookups)
	}
	if _, ok := resolver.regularFile("file"); ok {
		t.Error("a lookup after the limit")
	}
}
