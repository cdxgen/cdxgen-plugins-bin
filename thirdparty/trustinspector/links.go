package main

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Symbolic links in the coverage table. A link is followed inside the root,
// where the scanned system would follow it: an absolute target starts at the
// scanned root, and ".." stops there.

const (
	// maxLinkHops bounds the symlinks followed for one file, as Linux does.
	maxLinkHops = 40
	// maxLinkLookups bounds the path elements looked at for all links of a
	// scan. A CA store with a thousand links needs about ten thousand.
	maxLinkLookups = 5_000_000
)

var (
	errTooManyLinks = errors.New("too many levels of symbolic links")
	errLinkLookups  = errors.New("too many path lookups for symbolic links")
	errNotDirectory = errors.New("not a directory")
	// errLinkDepth is errTooManyLinks for a link that was reached through
	// others. On its own it may still lead to a file.
	errLinkDepth = errors.New("too many links before this one")
)

// linkResolver remembers where each link leads, so that it is followed once
// however many other links lead to it.
type linkResolver struct {
	root *os.Root
	// ends has the end of each link, by the resolved path of the link.
	ends map[string]linkEnd
	// lookups is what is left of maxLinkLookups.
	lookups int
}

// linkEnd is the path a link leads to, and the number of links on the way, with
// the link itself.
type linkEnd struct {
	path string
	hops int
	err  error
}

func newLinkResolver(root *os.Root) linkResolver {
	return linkResolver{root: root, ends: map[string]linkEnd{}, lookups: maxLinkLookups}
}

// exhausted reports whether the limit on lookups was reached.
func (r *linkResolver) exhausted() bool {
	return r.lookups <= 0
}

// regularFile returns the path of the regular file that a path leads to.
func (r *linkResolver) regularFile(name string) (string, bool) {
	resolved, _, err := r.resolve("", name, 0)
	if err != nil || resolved == "" {
		return "", false
	}
	info, err := r.root.Lstat(resolved)
	return resolved, err == nil && info.Mode().IsRegular()
}

// resolve returns the path that name leads to from a resolved directory, and
// the number of links on the way. Depth is the number of links that lead to
// name.
func (r *linkResolver) resolve(dir, name string, depth int) (string, int, error) {
	current, hops := dir, 0
	isDir := true
	for part := range strings.SplitSeq(name, "/") {
		if r.lookups--; r.exhausted() {
			return "", 0, errLinkLookups
		}
		if part == "" || part == "." {
			continue
		}
		if !isDir {
			return "", 0, errNotDirectory
		}
		if part == ".." {
			current = parentOf(current)
			continue
		}
		next := path.Join(current, part)
		end, known := r.ends[next]
		if !known {
			info, err := r.root.Lstat(next)
			if err != nil {
				return "", 0, err
			}
			if info.Mode().Type() != fs.ModeSymlink {
				current, isDir = next, info.IsDir()
				continue
			}
			end = r.follow(next, depth)
		}
		if end.err != nil {
			return "", 0, end.err
		}
		if hops += end.hops; hops > maxLinkHops {
			return "", 0, errTooManyLinks
		}
		// What follows a link to a file fails in the next lookup.
		current = end.path
	}
	return current, hops, nil
}

// follow returns the end of a link that is not known yet.
func (r *linkResolver) follow(link string, depth int) linkEnd {
	if depth == maxLinkHops {
		return linkEnd{err: errLinkDepth}
	}
	// A link that leads here again is a loop.
	r.ends[link] = linkEnd{err: errTooManyLinks}
	var end linkEnd
	target, err := r.root.Readlink(link)
	if err != nil {
		end.err = err
	} else {
		target = filepath.ToSlash(target)
		dir := parentOf(link)
		if path.IsAbs(target) {
			dir = ""
		}
		end.path, end.hops, end.err = r.resolve(dir, target, depth+1)
		end.hops++
	}
	switch {
	case errors.Is(end.err, errLinkDepth) && depth > 0:
		delete(r.ends, link)
		return end
	case errors.Is(end.err, errLinkDepth), end.err == nil && end.hops > maxLinkHops:
		end.err = errTooManyLinks
	}
	r.ends[link] = end
	return end
}

// parentOf returns the directory of a resolved path. The root, which is the
// empty path, is its own.
func parentOf(resolved string) string {
	return resolved[:max(strings.LastIndexByte(resolved, '/'), 0)]
}
