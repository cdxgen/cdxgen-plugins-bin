// Package overlay reads the file that `go build -overlay` takes and answers
// file reads the way the go command does under it.
//
// The go command names an overlaid file by the path it replaces, so a tool
// that opens that path itself would read content the build does not use. Every
// golem reader of a Go source, go.mod, go.work or vendor/modules.txt goes
// through Files instead. The walks that look for files the load left out visit
// the directories on disk, so they do not see a file that only the overlay
// has. A nil *Files is the disk without an overlay.
package overlay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The overlay file and what it names are untrusted input, so the sizes that
// are read into memory are bounded.
const (
	maxOverlaySize     = 16 << 20
	maxReplacementSize = 64 << 20
	maxTotalSize       = 512 << 20
)

// Files is a parsed overlay. All paths in it are absolute.
type Files struct {
	// sources maps a replaced path to the file that holds its content, and to
	// "" when the overlay removes the path.
	sources  map[string]string
	contents map[string][]byte
}

// Load reads and checks the overlay file at path. Relative paths inside it are
// resolved against dir, as the go command resolves them against the directory
// it runs in.
func Load(path, dir string) (*Files, error) {
	data, err := readRegular(path, maxOverlaySize)
	if err != nil {
		return nil, err
	}
	var parsed struct{ Replace map[string]*string }
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("not an overlay of the form {\"Replace\": {\"path\": \"file\"}}: %w", err)
	}
	if parsed.Replace == nil {
		return nil, errors.New(`not an overlay of the form {"Replace": {"path": "file"}}: it has no "Replace" object`)
	}
	names := make([]string, 0, len(parsed.Replace))
	for name := range parsed.Replace {
		names = append(names, name)
	}
	sort.Strings(names)
	files := &Files{sources: map[string]string{}, contents: map[string][]byte{}}
	total := 0
	for _, name := range names {
		source := parsed.Replace[name]
		if name == "" || source == nil {
			return nil, fmt.Errorf("the entry %q needs a path and a string value", name)
		}
		target := replacedPath(name, dir)
		if _, ok := files.sources[target]; ok {
			return nil, fmt.Errorf("the entry %q replaces a path that another entry replaces", name)
		}
		if *source == "" {
			files.sources[target] = ""
			continue
		}
		content, err := readRegular(absolute(*source, dir), maxReplacementSize)
		if err != nil {
			return nil, fmt.Errorf("the replacement of %q: %w", name, err)
		}
		if total += len(content); total > maxTotalSize {
			return nil, fmt.Errorf("the replacements hold more than %d bytes", maxTotalSize)
		}
		files.sources[target] = absolute(*source, dir)
		files.contents[target] = content
	}
	for target := range files.contents {
		if parent := files.replacedParent(target); parent != "" && files.sources[parent] != "" {
			return nil, fmt.Errorf("%q is replaced by a file, and %q below it is replaced too", filepath.Base(parent), filepath.Base(target))
		}
	}
	return files, nil
}

// readRegular reads a regular file of at most limit bytes. Its errors leave
// the path out, except for the error of the operating system.
func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// A FIFO or a device would block the read or never end.
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

func absolute(path, dir string) string {
	path = filepath.FromSlash(path)
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	if volume := filepath.VolumeName(dir); volume != "" && path != "" && os.IsPathSeparator(path[0]) {
		// \Temp on Windows is below the root of the drive in use, which is
		// how the go command reads it too.
		return filepath.Join(volume, path)
	}
	return filepath.Join(dir, path)
}

// replacedPath returns the path the go command will ask for. The go command
// compares paths as text, so an absolute path that reaches dir through another
// name of it (/tmp and /private/tmp on macOS, c:\src and C:\src on Windows) is
// written below dir.
func replacedPath(name, dir string) string {
	path := absolute(name, dir)
	if within(dir, path) {
		below, _ := filepath.Rel(dir, path)
		return filepath.Join(dir, below)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return path
	}
	// The path need not exist, so its nearest existing parent is resolved.
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			rest, _ := filepath.Rel(parent, path)
			resolved = filepath.Join(resolved, rest)
			if !within(realDir, resolved) {
				return path
			}
			below, _ := filepath.Rel(realDir, resolved)
			return filepath.Join(dir, below)
		}
		if parent == filepath.Dir(parent) {
			return path
		}
	}
}

func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// replacedParent returns the nearest directory above path that the overlay
// replaces or removes.
func (f *Files) replacedParent(path string) string {
	for parent := filepath.Dir(path); parent != path; path, parent = parent, filepath.Dir(parent) {
		if _, ok := f.sources[parent]; ok {
			return parent
		}
	}
	return ""
}

// Contents maps each replaced path to its content, without the removed paths.
func (f *Files) Contents() map[string][]byte {
	if f == nil {
		return nil
	}
	return f.contents
}

// ReplacesWithin reports whether the overlay names a path in dir.
func (f *Files) ReplacesWithin(dir string) bool {
	if f == nil || dir == "" {
		return false
	}
	for path := range f.sources {
		if within(filepath.Clean(dir), path) {
			return true
		}
	}
	return false
}

// Replaced reports whether the overlay supplies the content of path.
func (f *Files) Replaced(path string) bool {
	if f == nil {
		return false
	}
	_, ok := f.contents[filepath.Clean(path)]
	return ok
}

// Removed reports whether the build does not see path although it may be on
// disk: the overlay removes it, or a directory above it.
func (f *Files) Removed(path string) bool {
	if f == nil || f.Replaced(path) {
		return false
	}
	path = filepath.Clean(path)
	if _, ok := f.sources[path]; ok {
		return true
	}
	return f.replacedParent(path) != ""
}

// ReadFile returns the content the build sees at path.
func (f *Files) ReadFile(path string) ([]byte, error) {
	if f.Replaced(path) {
		return f.contents[filepath.Clean(path)], nil
	}
	if f.Removed(path) {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	return os.ReadFile(path)
}

// IsRegular reports whether the build sees a regular file at path. A symbolic
// link is not one.
func (f *Files) IsRegular(path string) bool {
	if f.Replaced(path) {
		return true
	}
	if f.Removed(path) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// FileNames lists the names in dir that are not directories, as the build sees
// them, in order.
func (f *Files) FileNames(dir string) []string {
	var names []string
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if !entry.IsDir() && !f.Removed(path) && !f.Replaced(path) {
			names = append(names, entry.Name())
		}
	}
	for path := range f.Contents() {
		if filepath.Dir(path) == filepath.Clean(dir) {
			names = append(names, filepath.Base(path))
		}
	}
	sort.Strings(names)
	return names
}

// WriteTemp writes the overlay with absolute paths to a temporary file, which
// is what the go command is given: it then does not matter in which directory
// that command runs. The caller removes the file with cleanup.
func (f *Files) WriteTemp() (path string, cleanup func(), err error) {
	data, err := json.Marshal(struct{ Replace map[string]string }{f.sources})
	if err != nil {
		return "", nil, err
	}
	file, err := os.CreateTemp("", "golem-overlay-*.json")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.Remove(file.Name()) }
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return file.Name(), cleanup, nil
}
