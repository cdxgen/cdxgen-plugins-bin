package main

// Path lookups in the scanned root filesystem.
//
// Databases are read only where Trivy's own walker reads them: regular files
// that no symbolic link leads to, so a link cannot name a file of the host, and a
// pipe or device cannot block the scan. Where a link has to be followed, a
// rootFilesystem resolves it inside the root. The host's own resolution must not
// be used for this, since it would follow the links to host files.

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aquasecurity/trivy/pkg/log"
)

const (
	// maxLinks is the number of symbolic links that Linux follows in one path.
	maxLinks = 40
	// maxPathLookups bounds the files that are looked at, and the elements of the
	// links that are followed, in one scan. The largest distribution images have
	// less than a million files.
	maxPathLookups = 5_000_000
	// maxDatabaseFile bounds the files that are read into memory. The dpkg and apk
	// databases of large images take a few tens of megabytes.
	maxDatabaseFile = 512 << 20
)

var (
	errTooManyLinks = errors.New("too many levels of symbolic links")
	errNotDirectory = errors.New("not a directory")
	errLookupLimit  = errors.New("too many path lookups in this scan")
	errFileTooLarge = errors.New("the file is too large")
	// errDepth is errTooManyLinks for a link that was reached through others. On
	// its own it may still lead to a file.
	errDepth = errors.New("too many links before this one")
)

// unlinkedPath returns the path on the host of a file or directory in the root
// filesystem, if neither it nor a directory above it is a symbolic link.
func unlinkedPath(rootfsTarget, name string) (string, fs.FileInfo, bool) {
	if !filepath.IsLocal(filepath.FromSlash(name)) {
		return "", nil, false
	}
	hostPath := rootfsTarget
	segments := strings.Split(name, "/")
	for i, segment := range segments {
		hostPath = filepath.Join(hostPath, segment)
		info, err := os.Lstat(hostPath)
		if err != nil {
			return "", nil, false
		}
		if i == len(segments)-1 {
			return hostPath, info, info.Mode()&fs.ModeSymlink == 0
		}
		if !info.IsDir() {
			return "", nil, false
		}
	}
	return "", nil, false
}

// regularFile returns the path on the host of a regular file that unlinkedPath
// accepts.
func regularFile(rootfsTarget, name string) (string, bool) {
	hostPath, info, ok := unlinkedPath(rootfsTarget, name)
	return hostPath, ok && info.Mode().IsRegular()
}

// readRegularFile reads a package database that regularFile accepts.
func readRegularFile(rootfsTarget, name string) ([]byte, bool) {
	hostPath, ok := regularFile(rootfsTarget, name)
	if !ok {
		return nil, false
	}
	data, err := readLimited(hostPath, maxDatabaseFile)
	if err != nil {
		log.Warn("A package database could not be read", warningCode(warnDatabaseUnreadable), log.FilePath(name), log.Err(err))
	}
	return data, err == nil
}

// readLimited reads a file of at most limit bytes.
func readLimited(hostPath string, limit int64) ([]byte, error) {
	file, err := os.Open(hostPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil {
		return nil, err
	} else if info.Size() > limit {
		return nil, errFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, errFileTooLarge
	}
	return data, err
}

// rootFilesystem resolves paths as a process does that has the scanned directory
// as its root directory: an absolute link starts again at that root, and ".."
// does not lead above it. It remembers directories and links, so that a link is
// followed once however many files are behind it. Paths inside are relative to
// the root, with slashes, and the root itself is the empty path.
type rootFilesystem struct {
	target string
	// dirs has the resolved paths of directories.
	dirs map[string]struct{}
	// links has the end of each symbolic link, by the resolved path of the link.
	links map[string]linkEnd
	// lookups is what is left of maxPathLookups.
	lookups int
}

// linkEnd is the file that a symbolic link leads to, and the number of links on
// the way, with the link itself.
type linkEnd struct {
	path  string
	links int
	err   error
}

func newRootFilesystem(target string) *rootFilesystem {
	return &rootFilesystem{
		target: target, dirs: make(map[string]struct{}), links: make(map[string]linkEnd), lookups: maxPathLookups,
	}
}

func (r *rootFilesystem) hostPath(resolved string) string {
	return filepath.Join(r.target, filepath.FromSlash(resolved))
}

// spend takes one lookup off the limit, and warns once when none is left.
func (r *rootFilesystem) spend() error {
	if r.lookups == 0 {
		return errLookupLimit
	}
	if r.lookups--; r.lookups == 0 {
		log.Warn("The package databases and symbolic links need too many path lookups, some commands, files and dependencies are not reported",
			warningCode(warnPathLookupLimit))
		return errLookupLimit
	}
	return nil
}

// stat returns the resolved path and the description of the file that a path
// leads to. With followLast unset, a link that is the last element of the path
// is described itself.
func (r *rootFilesystem) stat(name string, followLast bool) (string, fs.FileInfo, error) {
	resolved, _, err := r.resolve("", name, followLast, 0)
	if err == nil {
		err = r.spend()
	}
	if err != nil {
		return "", nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	info, err := os.Lstat(r.hostPath(resolved))
	return resolved, info, err
}

// resolve returns the resolved path that name leads to from a directory, and the
// number of links on the way. The last element has to exist only when it is
// followed. Depth is the number of links that lead to name.
func (r *rootFilesystem) resolve(dir, name string, followLast bool, depth int) (string, int, error) {
	current, links := dir, 0
	segments := pathSegments(name)
	for i, segment := range segments {
		if depth > 0 {
			if err := r.spend(); err != nil {
				return "", 0, err
			}
		}
		if segment == ".." {
			current = parentOf(current)
			continue
		}
		// On Windows, a name such as C: or NUL would leave the root filesystem.
		if !filepath.IsLocal(segment) {
			return "", 0, fs.ErrInvalid
		}
		next := segment
		if current != "" {
			next = current + "/" + segment
		}
		isLast := i == len(segments)-1
		if isLast && !followLast {
			return next, links, nil
		}
		if _, ok := r.dirs[next]; ok {
			current = next
			continue
		}
		end, isLink := r.links[next]
		if !isLink {
			if err := r.spend(); err != nil {
				return "", 0, err
			}
			info, err := os.Lstat(r.hostPath(next))
			switch {
			case err != nil:
				return "", 0, err
			case info.Mode()&fs.ModeSymlink != 0:
				end = r.follow(next, depth)
			case info.IsDir():
				r.dirs[next] = struct{}{}
				current = next
				continue
			case !isLast:
				return "", 0, errNotDirectory
			default:
				return next, links, nil
			}
		}
		if end.err != nil {
			return "", 0, end.err
		}
		if links += end.links; links > maxLinks {
			return "", 0, errTooManyLinks
		}
		current = end.path
		if _, ok := r.dirs[current]; !ok && current != "" && !isLast {
			return "", 0, errNotDirectory
		}
	}
	return current, links, nil
}

// follow returns the end of a link that is not known yet.
func (r *rootFilesystem) follow(link string, depth int) linkEnd {
	if depth == maxLinks {
		return linkEnd{err: errDepth}
	}
	// A link that leads here again is a loop.
	r.links[link] = linkEnd{err: errTooManyLinks}
	target, err := os.Readlink(r.hostPath(link))
	if err != nil {
		r.links[link] = linkEnd{err: err}
		return r.links[link]
	}
	target = filepath.ToSlash(target)
	dir := parentOf(link)
	if strings.HasPrefix(target, "/") {
		dir = ""
	}
	end := linkEnd{}
	end.path, end.links, end.err = r.resolve(dir, target, true, depth+1)
	end.links++
	switch {
	case errors.Is(end.err, errDepth) && depth > 0:
		delete(r.links, link)
		return end
	case errors.Is(end.err, errDepth), end.err == nil && end.links > maxLinks:
		end.err = errTooManyLinks
	}
	r.links[link] = end
	return end
}

// parentOf returns the directory of a resolved path. The root is its own.
func parentOf(resolved string) string {
	return resolved[:max(strings.LastIndexByte(resolved, '/'), 0)]
}

func pathSegments(name string) []string {
	return slices.DeleteFunc(strings.Split(name, "/"), func(segment string) bool {
		return segment == "" || segment == "."
	})
}
