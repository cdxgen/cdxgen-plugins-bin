package main

// File lists and package databases read from the scanned root filesystem.
//
// Trivy lists the files of a package only when it takes the package to be the
// distribution's own: by a fixed list of vendors for rpm, and by a list of
// third-party maintainers for dpkg. The wrapper reads the missing file lists
// from the package databases itself, after the scan.
//
// The root filesystem is untrusted, see rootfs.go.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"github.com/aquasecurity/trivy/pkg/log"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
	xos "github.com/aquasecurity/trivy/pkg/x/os"
)

const (
	// maxListedPathLength is PATH_MAX on Linux. No longer path can exist.
	maxListedPathLength = 4096
	// The largest distribution images list a few hundred thousand files. An rpm
	// header stores each directory name once, so a small database can describe
	// a list of paths many times its own size.
	maxListedFiles     = 2_000_000
	maxListedPathBytes = 256 << 20
	// The md5sums file of the largest packages takes a few megabytes.
	maxDpkgListSize  = 32 << 20
	maxDpkgListBytes = 512 << 20
	// maxRPMDatabaseSize bounds the copies of an rpm database and of its
	// write-ahead log, as in the rpm analyzer.
	maxRPMDatabaseSize = 1 << 30
)

// rpmDBPaths are the rpm databases Trivy looks for: Berkeley DB, ndb and
// sqlite, each in both locations, and the sqlite database of rpm-ostree.
var rpmDBPaths = []string{
	"usr/lib/sysimage/rpm/Packages",
	"var/lib/rpm/Packages",
	"usr/lib/sysimage/rpm/Packages.db",
	"var/lib/rpm/Packages.db",
	"usr/lib/sysimage/rpm/rpmdb.sqlite",
	"var/lib/rpm/rpmdb.sqlite",
	"usr/share/rpm/rpmdb.sqlite",
}

var errFileListBudget = errors.New("the package databases list too many files")

// fileListBudget bounds the files the wrapper lists on its own in one scan.
type fileListBudget struct {
	files     int
	pathBytes int
}

func newFileListBudget() *fileListBudget {
	return &fileListBudget{files: maxListedFiles, pathBytes: maxListedPathBytes}
}

// take reserves room for one path and reports whether there was any left.
func (b *fileListBudget) take(pathLength int) bool {
	if b.files < 1 || b.pathBytes < pathLength {
		return false
	}
	b.files--
	b.pathBytes -= pathLength
	return true
}

// takeList reserves room for a whole list, or for none of it.
func (b *fileListBudget) takeList(files []string) bool {
	if len(files) > b.files {
		return false
	}
	pathBytes := 0
	for _, file := range files {
		pathBytes += len(file)
	}
	if pathBytes > b.pathBytes {
		return false
	}
	b.files -= len(files)
	b.pathBytes -= pathBytes
	return true
}

// packagesToList returns the IDs of the OS packages whose files the wrapper has
// to list itself: those that Trivy lists no files for, and those installed for
// several architectures in the same version. Trivy looks a file list up by name,
// version and release, so it gives all of the latter the files of the first one.
func packagesToList(results trivytypes.Results) map[string]struct{} {
	type release struct{ name, version, release string }
	firstByRelease := make(map[release]string)
	pkgIDs := make(map[string]struct{})
	for _, result := range results {
		if result.Class != trivytypes.ClassOSPkg {
			continue
		}
		for _, pkg := range result.Packages {
			pkgID := normalizePkgID(pkg)
			if len(pkg.InstalledFiles) == 0 {
				pkgIDs[pkgID] = struct{}{}
			}
			key := release{pkg.Name, pkg.Version, pkg.Release}
			if first, ok := firstByRelease[key]; !ok {
				firstByRelease[key] = pkgID
			} else if first != pkgID {
				pkgIDs[first] = struct{}{}
				pkgIDs[pkgID] = struct{}{}
			}
		}
	}
	return pkgIDs
}

// copyRegularFile copies a file that regularFile accepts.
func copyRegularFile(rootfsTarget, name, target string, limit int64) error {
	hostPath, ok := regularFile(rootfsTarget, name)
	if !ok {
		return fmt.Errorf("%s is not a regular file", name)
	}
	src, err := os.Open(hostPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.Create(target)
	if err != nil {
		return err
	}
	defer dst.Close()
	size, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if err != nil {
		return err
	}
	if size > limit {
		return fmt.Errorf("%s is larger than %d bytes", name, limit)
	}
	return dst.Close()
}

// readRPMDatabases returns the packages of every rpm database of the root
// filesystem that can be read.
func readRPMDatabases(rootfsTarget string) [][]*rpmdb.PackageInfo {
	var databases [][]*rpmdb.PackageInfo
	for _, dbPath := range rpmDBPaths {
		if _, ok := regularFile(rootfsTarget, dbPath); !ok {
			continue
		}
		pkgList, err := readRPMDatabase(rootfsTarget, dbPath)
		switch {
		case err != nil && len(pkgList) == 0:
			log.Warn("An rpm database could not be read, its packages are reported without their metadata",
				warningCode(warnDatabaseUnreadable), log.FilePath(dbPath), log.Err(err))
			continue
		case err != nil:
			// The same words as in the rpm analyzer, so that it is said once.
			log.Warn("An rpm database could not be read completely, packages are missing",
				warningCode(warnDatabaseIncomplete), log.FilePath(dbPath), log.Err(err))
		}
		databases = append(databases, pkgList)
	}
	return databases
}

// parseRPMDatabases returns the packages of all rpm databases by ID. It lists the
// files of the packages in needFiles only. An ID that is in several databases
// keeps the metadata of the first one.
func parseRPMDatabases(databases [][]*rpmdb.PackageInfo, opts enrichmentOptions, needFiles map[string]struct{}) map[string]packageDecoration {
	packages := make(map[string]packageDecoration)
	budget := newFileListBudget()
	for _, pkgList := range databases {
		fromDB := make(map[string]packageDecoration, len(pkgList))
		for _, pkg := range pkgList {
			pkgID := rpmPackageID(pkg)
			_, listFiles := needFiles[pkgID]
			files, ghostFiles := rpmPackageFiles(pkg, listFiles, budget)
			decoration := packageDecoration{
				architecture:        pkg.Arch,
				source:              pkg.SourceRpm,
				vendor:              pkg.Vendor,
				installedFiles:      files,
				ghostInstalledFiles: ghostFiles,
			}
			if opts.includeCapabilities {
				decoration.capabilities = rpmPackageCapabilities(pkg)
			}
			fromDB[pkgID] = decoration
		}
		mergePackageMetadata(packages, fromDB)
	}
	return packages
}

// readRPMDatabase returns the packages that can be read, also with an error. It
// reads a private copy, because SQLite writes beside a database that it opens: a
// database in WAL mode, such as that of Photon, gets a -shm file, and the log is
// removed in the end. The scanned directory can be read-only, and another
// process can hold a lock on the database.
func readRPMDatabase(rootfsTarget, dbPath string) ([]*rpmdb.PackageInfo, error) {
	tempDir, err := xos.MkdirTemp("", "rpmdb-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tempDir)
	dbCopy := filepath.Join(tempDir, "Packages")
	if err := copyRegularFile(rootfsTarget, dbPath, dbCopy, maxRPMDatabaseSize); err != nil {
		return nil, err
	}
	// A log that cannot be read is reported by the rpm analyzer. A rollback
	// journal is never copied: it can name a file of the host, which SQLite would
	// delete.
	if err := copyRegularFile(rootfsTarget, dbPath+"-wal", dbCopy+"-wal", maxRPMDatabaseSize); err != nil {
		_ = os.Remove(dbCopy + "-wal")
	}

	db, err := rpmdb.Open(dbCopy)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.ListPackages()
}

// rpmPackageID returns the ID that Trivy's rpm analyzer gives a package. It
// ends in a dot when the package has no architecture, as a gpg-pubkey has not.
func rpmPackageID(pkg *rpmdb.PackageInfo) string {
	return pkg.Name + "@" + pkg.Version + "-" + pkg.Release + "." + pkg.Arch
}

func rpmPackageCapabilities(pkg *rpmdb.PackageInfo) []string {
	var capabilities []string
	for _, capability := range pkg.Provides {
		capability = strings.TrimSpace(capability)
		if capability == "" || capability == pkg.Name || strings.HasPrefix(capability, "rpmlib(") {
			continue
		}
		capabilities = append(capabilities, capability)
	}
	return capabilities
}

// rpmPackageFiles returns the files of a package when listFiles is set, and
// always its ghost files. Both are empty when the file list is inconsistent, by
// the checks of rpm itself, or when the budget is used up. The other metadata
// of the package is still valid then.
func rpmPackageFiles(pkg *rpmdb.PackageInfo, listFiles bool, budget *fileListBudget) (files, ghostFiles []string) {
	if len(pkg.DirIndexes) != len(pkg.BaseNames) || len(pkg.DirNames) > len(pkg.BaseNames) {
		return nil, nil
	}
	for i, baseName := range pkg.BaseNames {
		dirIndex := int(pkg.DirIndexes[i])
		if dirIndex < 0 || dirIndex >= len(pkg.DirNames) {
			return nil, nil
		}
		isGhost := i < len(pkg.FileFlags) && pkg.FileFlags[i]&rpmdb.RPMFILE_GHOST != 0
		if !listFiles && !isGhost {
			continue
		}
		dirName := pkg.DirNames[dirIndex]
		length := len(dirName) + len(baseName)
		if length > maxListedPathLength {
			continue
		}
		if !budget.take(length) {
			warnFileListBudget(pkg.Name)
			return nil, nil
		}
		file := path.Join(dirName, baseName)
		if listFiles {
			files = append(files, file)
		}
		if isGhost {
			ghostFiles = append(ghostFiles, file)
		}
	}
	return files, ghostFiles
}

func warnFileListBudget(pkgName string) {
	log.Warn("The package databases list too many files, a package is reported without them", warningCode(warnPackageFilesMissing), log.String("package", pkgName))
}

// dpkgFileLists reads the file lists of dpkg packages. The entries of many
// packages can lead to the same list, so each one is read once.
type dpkgFileLists struct {
	rootfs *rootFilesystem
	budget *fileListBudget
	// unread is what is left of maxDpkgListBytes.
	unread int64
	lists  map[string]dpkgFileList
}

// dpkgFileList holds the paths in one file, and whether it could be used.
type dpkgFileList struct {
	files []string
	ok    bool
}

func newDpkgFileLists(rootfs *rootFilesystem) *dpkgFileLists {
	return &dpkgFileLists{
		rootfs: rootfs, budget: newFileListBudget(), unread: maxDpkgListBytes, lists: make(map[string]dpkgFileList),
	}
}

// packageFiles returns the files of a dpkg package. Like Trivy, it prefers the
// md5sums file, which has neither directories nor symbolic links nor conffiles. A
// package without a usable one has its dpkg file list read, less the directories.
func (l *dpkgFileLists) packageFiles(name, arch string) []string {
	// The names come from the status file and must not lead to another directory.
	if name == "" || strings.ContainsAny(name+arch, `/\`) {
		return nil
	}
	const infoDir = "var/lib/dpkg/info/"
	qualifiedName := name + ":" + arch
	files := l.md5sums(infoDir + name + ".md5sums")
	if len(files) == 0 {
		files = l.md5sums(infoDir + qualifiedName + ".md5sums")
	}
	// An image can have both directories.
	distroless := l.md5sums("var/lib/dpkg/status.d/" + name + ".md5sums")
	if len(files)+len(distroless) == 0 {
		for _, list := range []string{infoDir + name + ".list", infoDir + qualifiedName + ".list"} {
			if read := l.pathList(list); read.ok {
				files = read.files
				break
			}
		}
	}
	if !l.budget.takeList(files) || !l.budget.takeList(distroless) {
		warnFileListBudget(name)
		return nil
	}
	if len(distroless) == 0 {
		return files
	}
	return slices.Concat(files, distroless)
}

func (l *dpkgFileLists) md5sums(path string) []string {
	return l.read(path, func(line string) (string, bool) {
		_, file, found := strings.Cut(line, "  ")
		return "/" + file, found && file != ""
	}).files
}

func (l *dpkgFileLists) pathList(path string) dpkgFileList {
	if _, known := l.lists[path]; !known {
		list := l.read(path, func(line string) (string, bool) { return line, strings.HasPrefix(line, "/") })
		list.files = withoutDirectories(l.rootfs, list.files)
		l.lists[path] = list
	}
	return l.lists[path]
}

// read returns the paths in a file with one path in each line. The list is empty
// when a line does not have the expected format or a limit is reached.
func (l *dpkgFileLists) read(path string, parse func(line string) (string, bool)) dpkgFileList {
	if list, known := l.lists[path]; known {
		return list
	}
	list := dpkgFileList{}
	if hostPath, ok := regularFile(l.rootfs.target, path); ok {
		data, err := readLimited(hostPath, min(maxDpkgListSize, l.unread))
		if err == nil {
			l.unread -= int64(len(data))
			list.files, list.ok, err = listedPaths(data, l.budget, parse)
		}
		if err != nil {
			log.Warn("A file list of dpkg could not be read", warningCode(warnPackageFilesMissing), log.FilePath(path), log.Err(err))
		}
	}
	l.lists[path] = list
	return list
}

// listedPaths reads one path from each line. It reports false when a line does not
// have the expected format, and an error when the list does not fit in the budget,
// which it does not use up.
func listedPaths(data []byte, budget *fileListBudget, parse func(line string) (string, bool)) ([]string, bool, error) {
	var files []string
	left := *budget
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		file, ok := parse(line)
		if !ok {
			return nil, false, nil
		}
		if len(file) > maxListedPathLength {
			continue
		}
		if !left.take(len(file)) {
			return nil, false, errFileListBudget
		}
		files = append(files, file)
	}
	if scanner.Err() != nil {
		return nil, false, nil
	}
	return files, true, nil
}

// withoutDirectories drops the paths that are directories, either because
// another path is below them or because the root filesystem has a directory
// there. A symbolic link to a directory is kept: the package installed the link.
func withoutDirectories(rootfs *rootFilesystem, files []string) []string {
	parents := make(map[string]struct{})
	for _, file := range files {
		parents[path.Dir(file)] = struct{}{}
	}
	var kept []string
	for _, file := range files {
		if _, isParent := parents[file]; isParent {
			continue
		}
		if _, info, err := rootfs.stat(file, false); err == nil && info.IsDir() {
			continue
		}
		kept = append(kept, file)
	}
	return kept
}
