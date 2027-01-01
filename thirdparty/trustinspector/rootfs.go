package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// rootfs coverage: which directories are scanned, with which sourceType, and
// the parsing bounds (PLAN section 4.1).

// Bounds (PLAN section 4.1). They are variables so tests can tighten them;
// production values: 16 MiB per file, 128 MiB per binary, 20,000 files read
// per tree, 500,000 directory entries visited per tree, depth 12, 100
// warnings.
var (
	// maxMaterialFileBytes skips files over 16 MiB; reads are capped at it
	// too, so a file cannot grow past it after the size check.
	maxMaterialFileBytes = int64(16) << 20
	// maxEmbeddedFileBytes bounds the --embedded binary scan at 128 MiB.
	maxEmbeddedFileBytes = int64(128) << 20
	// maxFilesPerTree stops a walk after reading 20,000 files.
	maxFilesPerTree = 20000
	// maxEntriesPerTree stops a walk after visiting 500,000 entries of any
	// type (directories, symlinks, files), so trees of empty directories or
	// links cannot make a walk unbounded.
	maxEntriesPerTree = 500000
	// maxScanDepth is the maximum path depth (relative to the scanned
	// directory) a file may have; deeper directories are not descended.
	maxScanDepth = 12
	// maxSweepDepth is the depth limit of the sweep of the whole tree.
	maxSweepDepth = 64
	// maxWarnings caps the envelope warnings list.
	maxWarnings = 100
)

// scanOptions carries the rootfs/certs mode flags.
type scanOptions struct {
	Embedded  bool
	ExtraDirs []string
	// TableOnly leaves out the sweep of the whole tree. The Linux host mode
	// sets it: it lists the trust stores of the running system, not every
	// key and certificate on its disks.
	TableOnly bool
}

// candidateDir is one scanned location (relative to the root), the
// sourceType its findings carry, and the trustDomain a material found in it
// reports; rows of no trust domain leave it empty.
type candidateDir struct {
	rel         string
	isFile      bool // the candidate is a single file, not a directory
	sourceType  string
	trustDomain string
}

// sourceTypeKeyring is the sourceType of the package manager rows.
const sourceTypeKeyring = "repository-keyring"

// The trust domains of the CA rows. The other domains are the package managers
// whose keys a row holds.
const (
	domainCAStore = "ca-store"
	// domainDistrusted is the domain of a certificate the system distrusts:
	// one in a blocklist directory, or one that a file marks as distrusted.
	domainDistrusted = "ca-distrusted"
)

// trustSources are the p11-kit trust sources of the distributions. Each has
// its own blocklist (older releases: blacklist) and anchors directory.
var trustSources = []string{
	"etc/pki/ca-trust/source", "usr/share/pki/ca-trust-source", // Fedora family
	"etc/pki/trust", "usr/share/pki/trust", // SUSE
	"etc/ca-certificates/trust-source", "usr/share/ca-certificates/trust-source", // Arch
}

// candidateDirs is the coverage table. Its order decides the trust domain of
// a path that lies in several rows, because deriveTrustDomain takes the first
// row that holds the path: the ca-blocklist rows come first, so that no path
// inside a blocklist reads as trusted, then the ca-store rows, then the
// repository-keyring rows. sourceTypes follow PLAN section 4.1;
// repository-keyring entries keep their report-1 sourceType. The
// trustDomain of a row is the one deriveTrustDomain reports for every path
// inside the location, so a trust domain comes from this table or from what a
// file states about one certificate, and from nothing else.
func candidateDirs() []candidateDir {
	var dirs []candidateDir
	for _, source := range trustSources {
		for _, name := range []string{"blocklist", "blacklist"} {
			dirs = append(dirs, candidateDir{rel: path.Join(source, name), sourceType: "ca-blocklist", trustDomain: domainDistrusted})
		}
	}
	for _, source := range trustSources {
		dirs = append(dirs, candidateDir{rel: source, sourceType: "ca-store", trustDomain: domainCAStore})
	}
	dirs = append(dirs, []candidateDir{
		// ca-store: report-1's list plus the RHEL/Fedora and var/lib
		// locations (update-ca-trust(8), update-ca-certificates(8)).
		{rel: filepath.Join("etc", "ssl", "certs"), sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("etc", "ssl", "cert.pem"), isFile: true, sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("usr", "local", "share", "ca-certificates"), sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("usr", "share", "ca-certificates"), sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("etc", "pki", "tls", "certs"), sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("etc", "pki", "ca-trust", "extracted"), sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("var", "lib", "ca-certificates"), sourceType: "ca-store", trustDomain: "ca-store"},
		{rel: filepath.Join("etc", "ca-certificates", "extracted"), sourceType: "ca-store", trustDomain: "ca-store"},
	}...)
	for _, row := range []struct {
		domain string
		files  bool
		rels   []string
	}{
		// sources.list.d holds the keys written into Signed-By fields.
		{"apt", false, []string{"etc/apt/trusted.gpg.d", "usr/share/keyrings", "etc/apt/keyrings", "etc/apt/sources.list.d"}},
		{"apt", true, []string{"etc/apt/trusted.gpg"}},
		// Fedora, distribution-gpg-keys, SUSE (pqkeys holds the certificates of
		// its post-quantum signing keys) and ALT, in this order.
		{"rpm", false, []string{"etc/pki/rpm-gpg", "usr/share/pki/rpm-gpg", "usr/share/distribution-gpg-keys", "usr/lib/rpm/gnupg/keys", "usr/lib/rpm/pqkeys", "usr/lib/alt-gpgkeys"}},
		// Alpine and its relatives, and Chimera.
		{"apk", false, []string{"etc/apk/keys", "usr/share/apk/keys", "usr/lib/apk/keys"}},
		{"pacman", false, []string{"usr/share/pacman/keyrings"}},
		// The keyring pacman verifies with, filled from the one above.
		{"pacman", true, []string{"etc/pacman.d/gnupg/pubring.gpg"}},
		{"xbps", false, []string{"var/db/xbps/keys"}},
		// The key Gentoo's repos.conf verifies the repository with.
		{"portage", true, []string{"usr/share/openpgp-keys/gentoo-release.asc"}},
	} {
		for _, rel := range row.rels {
			dirs = append(dirs, candidateDir{rel: rel, isFile: row.files, sourceType: sourceTypeKeyring, trustDomain: row.domain})
		}
	}
	// server-config: server chain files and keys live here.
	for _, rel := range []string{
		filepath.Join("etc", "nginx"),
		filepath.Join("etc", "apache2"),
		filepath.Join("etc", "httpd"),
		filepath.Join("etc", "haproxy"),
		filepath.Join("etc", "letsencrypt", "live"),
		filepath.Join("etc", "letsencrypt", "archive"),
		filepath.Join("etc", "kubernetes", "pki"),
		filepath.Join("var", "lib", "kubelet", "pki"),
		filepath.Join("etc", "docker", "certs.d"),
		filepath.Join("etc", "containerd", "certs.d"),
		filepath.Join("etc", "envoy"),
		filepath.Join("etc", "traefik"),
	} {
		dirs = append(dirs, candidateDir{rel: rel, sourceType: "server-config"})
	}
	// java-truststore roots: any regular file with a keystore name under
	// these trees is content-sniffed (magic), never trusted by name.
	for _, rel := range []string{
		filepath.Join("usr", "lib", "jvm"),
		filepath.Join("opt"),
		filepath.Join("etc", "ssl", "certs", "java"),
		filepath.Join("etc", "pki", "java"),
		filepath.Join("usr", "share", "elasticsearch"),
	} {
		dirs = append(dirs, candidateDir{rel: rel, sourceType: "java-truststore"})
	}
	// language-bundle roots: any cacert.pem under these trees (certifi,
	// botocore, pip's vendored certifi, ruby gems).
	for _, rel := range []string{
		filepath.Join("usr", "lib"),
		filepath.Join("usr", "local", "lib"),
		filepath.Join("opt"),
	} {
		dirs = append(dirs, candidateDir{rel: rel, sourceType: "language-bundle"})
	}
	return dirs
}

// rootScan confines every file access of a scan to the scanned root.
// os.Root resolves each name inside the root and refuses any symlink, in any
// path component, that leads outside it, so an image cannot point the scan
// at host files; symlinks as the final component and non-regular files
// (FIFOs, devices, sockets) are skipped outright. Every name is
// slash-separated and relative to the root; reported paths are that name with
// a leading "/".
type rootScan struct {
	root        *os.Root
	fsys        fs.FS
	accumulator *materialAccumulator
	warnings    *warningList
	// collected records the files already parsed, so a file inside two
	// candidate directories (etc/ssl/certs/java/cacerts) is read once, by the
	// more specific candidate, which is walked first.
	collected map[string]bool
	// linked records the files read through a symlink, per trust domain.
	linked map[string]bool
	// sweeps is set when the whole tree is swept after the table, which reads
	// what lies too deep for a table walk.
	sweeps bool
}

// scanRootfsTrustMaterials walks the coverage table under root and returns
// the deduplicated materials plus any warnings produced by bound hits.
func scanRootfsTrustMaterials(root string, options scanOptions) ([]trustMaterial, []string, error) {
	confined, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer confined.Close()
	scan := &rootScan{
		root:        confined,
		fsys:        confined.FS(),
		accumulator: newMaterialAccumulator(),
		warnings:    &warningList{},
		collected:   map[string]bool{},
		linked:      map[string]bool{},
		sweeps:      !options.TableOnly,
	}
	deselected := scan.deselectedCACertificates()

	candidates := candidateDirs()
	for i := range candidates {
		candidates[i].rel = filepath.ToSlash(candidates[i].rel)
	}
	// Most specific first: a file under two candidates takes the sourceType
	// of the deeper one.
	sort.SliceStable(candidates, func(i, j int) bool {
		return strings.Count(candidates[i].rel, "/") > strings.Count(candidates[j].rel, "/")
	})
	for _, candidate := range candidates {
		if candidate.isFile {
			if info, err := scan.root.Lstat(candidate.rel); err == nil {
				scan.collectEntry(candidate.rel, info.Mode().Type(), candidate)
			}
			continue
		}
		scan.walkMaterialDir(candidate)
	}

	// --extra-dir <rel>: generic directories requested on the command line.
	for _, rel := range options.ExtraDirs {
		scan.walkMaterialDir(candidateDir{rel: path.Clean(filepath.ToSlash(rel)), sourceType: "generic"})
	}

	// --embedded: opt-in scan of the whole root for PEM blocks inside ELF,
	// Mach-O and PE binaries.
	if options.Embedded {
		scan.walkEmbeddedBinaries()
	}

	if scan.sweeps {
		scan.sweepTree()
	}

	materials := scan.accumulator.resolve()
	applyCADeselected(materials, deselected)
	if issuerWarnings := linkIssuers(materials, scan.accumulator.certs); len(issuerWarnings) > 0 {
		scan.warnings.add(issuerWarnings...)
	}
	return materials, scan.warnings.list(), nil
}

// errNotRegularFile and errFileTooLarge are the reasons readRegularFile skips
// a file.
var (
	errNotRegularFile = errors.New("not a regular file")
	errFileTooLarge   = errors.New("file too large")
)

// readRegularFile reads a regular file of at most limit bytes. The final
// path component must not be a symlink, the file must be regular when opened
// (not a FIFO or device, which could block or never end), and the read itself
// is capped, so a file growing after the size check is still bounded.
func readRegularFile(open func() (fs.File, error), lstat func() (fs.FileInfo, error), limit int64) ([]byte, error) {
	info, err := lstat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegularFile
	}
	if info.Size() > limit {
		return nil, errFileTooLarge
	}
	file, err := open()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err = file.Stat(); err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegularFile
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errFileTooLarge
	}
	return data, nil
}

// readFile reads name (relative to the root) under the confinement and
// bounds of readRegularFile.
func (s *rootScan) readFile(name string, limit int64) ([]byte, error) {
	return readRegularFile(
		func() (fs.File, error) { return s.root.Open(name) },
		func() (fs.FileInfo, error) { return s.root.Lstat(name) },
		limit,
	)
}

// readHostFile reads a file named on the command line (certs mode): not
// confined to a root, but held to the same regular-file and size rules.
func readHostFile(name string, limit int64) ([]byte, error) {
	return readRegularFile(
		func() (fs.File, error) { return os.Open(name) },
		func() (fs.FileInfo, error) { return os.Lstat(name) },
		limit,
	)
}

type warningList struct {
	items     []string
	seen      map[string]bool
	truncated bool
}

func (w *warningList) add(warnings ...string) {
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	for _, warning := range warnings {
		if w.seen[warning] {
			continue
		}
		w.seen[warning] = true
		if len(w.items) >= maxWarnings {
			w.truncated = true
			return
		}
		w.items = append(w.items, warning)
	}
}

func (w *warningList) list() []string {
	sort.Strings(w.items)
	if w.truncated {
		w.items = append(w.items, fmt.Sprintf("further warnings suppressed (limit %d)", maxWarnings))
	}
	return w.items
}

// walkMaterialDir walks one candidate directory with the bounds from PLAN
// section 4.1: non-regular files skipped, 16 MiB per file, 20,000 files read
// and 500,000 entries visited per tree, depth 12 (deeper directories are not
// descended). Each bound hit adds an envelope warning.
func (s *rootScan) walkMaterialDir(row candidateDir) {
	base := row.rel
	if info, err := s.root.Stat(base); err != nil || !info.IsDir() {
		return
	}
	fileCount, entryCount := 0, 0
	_ = fs.WalkDir(s.fsys, base, func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		entryCount++
		if entryCount > maxEntriesPerTree {
			s.warnings.add(fmt.Sprintf("entry limit (%d) reached in /%s", maxEntriesPerTree, base))
			return fs.SkipAll
		}
		if d.IsDir() {
			if name != base && strings.Count(strings.TrimPrefix(name, base+"/"), "/")+1 >= maxScanDepth {
				if !s.sweeps {
					s.warnings.add(fmt.Sprintf("depth limit (%d) exceeded in /%s", maxScanDepth, base))
				}
				return fs.SkipDir
			}
			return nil
		}
		if fileCount >= maxFilesPerTree {
			if s.wanted(name, d.Type(), row) {
				s.warnings.add(fmt.Sprintf("file count limit (%d) reached in /%s", maxFilesPerTree, base))
				return fs.SkipAll
			}
			return nil
		}
		if s.collectEntry(name, d.Type(), row) {
			fileCount++
		}
		return nil
	})
}

// wanted reports whether the table reads an entry: a regular file it has not
// read yet, or a symlink in a row with a trust domain, that the row's filter
// lets through. In a keyring row a file of any name is read when its first
// bytes hold a key.
func (s *rootScan) wanted(name string, mode fs.FileMode, row candidateDir) bool {
	if mode == fs.ModeSymlink {
		return row.trustDomain != "" && looksLikeTrustMaterialPath("/"+name, row.sourceType)
	}
	if !mode.IsRegular() || s.collected[name] {
		return false
	}
	return looksLikeTrustMaterialPath("/"+name, row.sourceType) ||
		(row.sourceType == sourceTypeKeyring && s.headHoldsPackageKey(name))
}

// collectEntry parses one file of a table row, or the file a symlink in it
// leads to. It reports whether the entry was one the row reads.
func (s *rootScan) collectEntry(name string, mode fs.FileMode, row candidateDir) bool {
	if !s.wanted(name, mode, row) {
		return false
	}
	if mode == fs.ModeSymlink {
		s.collectLinked(name, row)
		return true
	}
	if data := s.loadFile(name); data != nil {
		s.addEntries(parseFileMaterials(data, "/"+name, row.sourceType, s.warnings))
	}
	return true
}

// collectLinked reads the file a symlink in a table row leads to, when that
// file is in no row that says the same about it: a CA certificate or a package
// key kept elsewhere and linked into the store or the keyring directory is
// trusted, or distrusted, as if it were there. The material names the file
// itself, not the link, and carries the sourceType and the trust domain of the
// row. Private keys and keystores are left to the walk that finds the file.
func (s *rootScan) collectLinked(link string, row candidateDir) {
	name, ok := s.resolveLink(link)
	if !ok || inPrivateKeyDirectory(name) {
		return
	}
	relPath := "/" + name
	domain := deriveTrustDomain(relPath)
	if domain == row.trustDomain || (domain != "generic" && row.trustDomain != domainDistrusted) {
		return
	}
	key := row.trustDomain + "\x00" + name
	if s.linked[key] {
		return
	}
	s.linked[key] = true
	data, err := s.readFile(name, maxMaterialFileBytes)
	if err != nil || len(data) == 0 {
		return
	}
	for _, entry := range parseLabelledFile(data, relPath, row.sourceType, row.trustDomain, s.warnings) {
		if entry.material.Kind == "certificate" || entry.material.Kind == "public-key" {
			s.accumulator.add(entry.material, entry.location)
		}
	}
}

// maxLinkHops bounds the symlinks followed for one file, and maxLinkParts the
// path elements still to resolve.
const (
	maxLinkHops  = 40
	maxLinkParts = 1024
)

// resolveLink follows the symlinks of a path inside the root, where the
// scanned system would: an absolute target starts at the scanned root, and
// ".." stops there. It returns the path of the regular file they lead to.
func (s *rootScan) resolveLink(name string) (string, bool) {
	pending := strings.Split(name, "/")
	resolved := ""
	hops := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if resolved = path.Dir(resolved); resolved == "." {
				resolved = ""
			}
			continue
		}
		next := path.Join(resolved, part)
		info, err := s.root.Lstat(next)
		if err != nil {
			return "", false
		}
		if info.Mode().Type() != fs.ModeSymlink {
			if len(pending) == 0 {
				return next, info.Mode().IsRegular()
			}
			resolved = next
			continue
		}
		target, err := s.root.Readlink(next)
		if err != nil {
			return "", false
		}
		target = filepath.ToSlash(target)
		parts := strings.Split(target, "/")
		if hops++; hops > maxLinkHops || len(parts)+len(pending) > maxLinkParts {
			return "", false
		}
		if path.IsAbs(target) {
			resolved = ""
		}
		pending = append(parts, pending...)
	}
	return "", false
}

// loadFile reads a file in full and marks it collected. It returns nil for a
// file that is empty, cannot be read or is over the size limit, which is a
// warning.
func (s *rootScan) loadFile(name string) []byte {
	data, err := s.readFile(name, maxMaterialFileBytes)
	if errors.Is(err, errFileTooLarge) {
		s.warnings.add(fmt.Sprintf("file over %d MiB skipped: /%s", maxMaterialFileBytes>>20, name))
	}
	if err != nil || len(data) == 0 {
		return nil
	}
	s.collected[name] = true
	return data
}

// addEntries feeds what one file holds into the accumulator.
func (s *rootScan) addEntries(entries []parsedEntry) {
	for _, entry := range entries {
		s.accumulator.add(entry.material, entry.location)
	}
}

// parsedEntry pairs a built material with the location it was found at.
type parsedEntry struct {
	material *trustMaterial
	location certLocation
}

// parseFileMaterials runs the format sniffers over one file's bytes and
// returns one material per finding, each with its location record.
func parseFileMaterials(data []byte, relPath, sourceType string, warnings *warningList) []parsedEntry {
	return parseLabelledFile(data, relPath, sourceType, deriveTrustDomain(relPath), warnings)
}

// parseLabelledFile is parseFileMaterials for a file whose trust domain does
// not follow from its path.
func parseLabelledFile(data []byte, relPath, sourceType, trustDomain string, warnings *warningList) []parsedEntry {
	sha1Value, sha256Value := digestBytes(data)
	fileExtension := strings.TrimPrefix(strings.ToLower(filepath.Ext(relPath)), ".")
	location := certLocation{
		path:          relPath,
		sourceType:    sourceType,
		trustDomain:   trustDomain,
		fileExtension: fileExtension,
		sha1Value:     sha1Value,
		sha256Value:   sha256Value,
	}

	// OpenPGP keyrings keep their report-1 handling. A file holding OpenPGP
	// keys can hold certificates too, so both readers always run.
	var entries []parsedEntry
	openPGPData := data
	if isAptSourcesFile(relPath) {
		openPGPData = signedByKeys(data)
	}
	openPGPMaterials := parseOpenPGPMaterials(openPGPData, relPath, sha1Value, sha256Value, trustDomain, sourceType, fileExtension)
	if len(openPGPMaterials) >= maxOpenPGPKeys && warnings != nil {
		warnings.add(fmt.Sprintf("OpenPGP key limit (%d) reached in %s", maxOpenPGPKeys, relPath))
	}
	for i := range openPGPMaterials {
		entries = append(entries, parsedEntry{material: &openPGPMaterials[i], location: location})
	}

	// Only a package manager location makes a bare public key trust material;
	// cdxgen reads the public key files elsewhere itself.
	if sourceType == sourceTypeKeyring {
		keys, limited := parsePackageKeys(data)
		if limited && warnings != nil {
			warnings.add(fmt.Sprintf("PEM block limit (%d) reached in %s", pemScanLimit, relPath))
		}
		for _, key := range keys {
			entries = append(entries, parsedEntry{material: key.material(relPath), location: location})
		}
	}

	sniffed, err := sniffTrustMaterial(data, relPath)
	if err != nil {
		return entries
	}
	if warnings != nil {
		warnings.add(sniffed.notes...)
	}
	for index, parsed := range sniffed.certificates {
		material := parsed.material(relPath, index+1)
		entries = append(entries, parsedEntry{material: material, location: location.withTrust(parsed.trust)})
	}
	for index, privateKey := range sniffed.privateKeys {
		// A private key carries its container format and the facts about its
		// public side; no digest of the file is emitted. Each key in a file
		// is its own material.
		material := &trustMaterial{
			Kind:       "private-key",
			Path:       relPath,
			SourceType: sourceType,
			Format:     privateKey.format,
			Properties: []property{{Name: "cdx:crypto:sourceType", Value: sourceType}},
			dedupID:    fmt.Sprintf("%s#%d", relPath, index),
		}
		privateKey.facts.apply(material)
		entries = append(entries, parsedEntry{
			material: material,
			location: certLocation{path: relPath, sourceType: sourceType},
		})
	}
	for _, keystore := range sniffed.keystores {
		// A keystore gives the certificates it holds, every one of them
		// (parsed, lenient or unreadable). The container itself is a
		// material when it was not read in full, when it holds private keys or
		// secret keys, or when it holds no certificate at all:
		// keystoreReadable "false" (nothing read),
		// "partial", or "true" (read in full, with key entries counted but
		// never read).
		for index, entry := range keystore.certs {
			entries = append(entries, parsedEntry{material: entry.material(relPath, index+1), location: location})
		}
		if keystore.complete && len(keystore.certs) > 0 && keystore.privateKeyEntries == 0 && keystore.secretKeyEntries == 0 {
			continue
		}
		readable := "false"
		switch {
		case keystore.complete:
			readable = "true"
		case len(keystore.certs) > 0:
			readable = "partial"
		}
		entries = append(entries, parsedEntry{
			material: &trustMaterial{
				Kind:               "keystore",
				Path:               relPath,
				Name:               filepath.Base(relPath),
				SourceType:         sourceType,
				Format:             keystore.format,
				PrivateKeyEntries:  keystore.privateKeyEntries,
				SecretKeyEntries:   keystore.secretKeyEntries,
				SecretKeyAlgorithm: keystore.secretKeyAlgorithm,
				SecretKeySize:      keystore.secretKeySize,
				KeyPairings:        keystore.keyPairings,
				Properties: []property{
					{Name: "cdx:crypto:sourceType", Value: sourceType},
					{Name: "cdx:crypto:keystoreReadable", Value: readable},
				},
			},
			location: certLocation{path: relPath, sourceType: sourceType},
		})
	}
	return entries
}

// withTrust returns the location with the labels for what the file states
// about the trust of one certificate, by the rules of the p11-kit trust
// module: distrust holds wherever it is stated, everything in an anchors
// directory is trusted otherwise, and a certificate directly in a trust source
// is trusted only when its file says so, which a plain certificate file
// cannot.
func (l certLocation) withTrust(trust certTrust) certLocation {
	if trust == trustDistrusted {
		l.sourceType, l.trustDomain = "ca-blocklist", domainDistrusted
		return l
	}
	if l.trustDomain != domainCAStore {
		return l
	}
	for _, source := range trustSources {
		if !pathInLocation(l.path, source, false) {
			continue
		}
		if pathInLocation(l.path, source+"/anchors", false) {
			return l
		}
		if trust == trustUnstated {
			trust = trustNeither
		}
	}
	if trust == trustNeither {
		// Listed in the store, but no anchor of it.
		l.sourceType, l.trustDomain = "ca-deselected", "generic"
	}
	return l
}

// isAptSourcesFile reports whether a path names a deb822 sources file of apt.
func isAptSourcesFile(relPath string) bool {
	return strings.HasSuffix(relPath, ".sources") && pathInLocation(relPath, "etc/apt/sources.list.d", false)
}

// inPrivateKeyDirectory reports whether a root-relative path lies in one of
// the private key directories of the system.
func inPrivateKeyDirectory(name string) bool {
	return strings.HasPrefix(name, "etc/ssl/private/") || strings.HasPrefix(name, "etc/pki/tls/private/")
}

// looksLikeTrustMaterialPath decides whether a table walk inspects a file. It
// works on the root-relative path.
//
// The "private" exclusion (G7) tests the path relative to the scanned root,
// not the absolute host path: a scan rooted at a macOS temp directory (which
// lives under /private/...) must still find everything. The exclusion matches
// the segment "private" only directly under etc/ssl/ or etc/pki/tls/, the
// real key directories (update-ca-certificates(8)). The table walks keep to
// trust stores and server configuration; the sweep reads the key directories.
//
// Dedicated walks apply their own name filter: the language-bundle walk only
// follows cacert.pem, and the java-truststore walk only follows keystore
// names; the content sniff then decides what the file really is.
func looksLikeTrustMaterialPath(relPath, sourceType string) bool {
	lowerPath := strings.TrimPrefix(strings.ToLower(filepath.ToSlash(relPath)), "/")
	if inPrivateKeyDirectory(lowerPath) {
		return false
	}
	base := strings.ToLower(filepath.Base(relPath))
	switch sourceType {
	case "language-bundle":
		return base == "cacert.pem"
	case "java-truststore":
		return isJavaKeystoreName(base)
	case sourceTypeKeyring:
		if isAptSourcesFile(relPath) {
			return true
		}
	}
	if base == "trusted.gpg" || strings.HasPrefix(base, "rpm-gpg-key") {
		return true
	}
	// Keystore-looking names are inspected wherever they appear; the content
	// sniff (magic) decides what they actually are.
	if isJavaKeystoreName(base) {
		return true
	}
	for _, suffix := range []string{".asc", ".gpg", ".pgp", ".pub", ".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".p12", ".pfx", ".jks", ".jceks", ".truststore", ".key", p11KitSuffix} {
		if strings.HasSuffix(lowerPath, suffix) {
			return true
		}
	}
	return strings.Contains(lowerPath, "/certs/")
}

// isJavaKeystoreName matches the keystore file names Java tooling looks for
// (keytool -cacerts, jssecacerts, and the common extensions).
func isJavaKeystoreName(base string) bool {
	switch base {
	case "cacerts", "jssecacerts":
		return true
	}
	for _, suffix := range []string{".jks", ".jceks", ".truststore", ".p12", ".pfx"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

// deselectedCACertificates reads etc/ca-certificates.conf and returns the
// root-relative paths of entries disabled with a leading "!". Debian's
// update-ca-certificates(8): "the listed certificates will be removed" /
// lines prefixed with ! are deactivated; the files may still exist under
// usr/share/ca-certificates. Entries are relative to that directory; one that
// resolves outside it is ignored.
// https://manpages.debian.org/bookworm/ca-certificates/update-ca-certificates.8.en.html
func (s *rootScan) deselectedCACertificates() map[string]bool {
	data, err := s.readFile("etc/ca-certificates.conf", maxMaterialFileBytes)
	if err != nil {
		return nil
	}
	const base = "usr/share/ca-certificates/"
	deselected := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		entry, ok := strings.CutPrefix(strings.TrimSpace(line), "!")
		if !ok {
			continue
		}
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		if name := path.Join(base, entry); strings.HasPrefix(name, base) {
			deselected[name] = true
		}
	}
	if len(deselected) == 0 {
		return nil
	}
	return deselected
}

// applyCADeselected marks locations that point at a certificate disabled in
// etc/ca-certificates.conf with sourceType ca-deselected.
func applyCADeselected(materials []trustMaterial, deselected map[string]bool) {
	if len(deselected) == 0 {
		return
	}
	for index := range materials {
		material := &materials[index]
		isDeselected := false
		for _, path := range material.Paths {
			if deselected[strings.Trim(path, "/")] {
				isDeselected = true
				break
			}
		}
		if !isDeselected {
			continue
		}
		if deselected[strings.Trim(material.Path, "/")] {
			material.SourceType = "ca-deselected"
			for i := range material.Properties {
				if material.Properties[i].Name == "cdx:crypto:sourceType" {
					material.Properties[i].Value = "ca-deselected"
				}
			}
		}
		has := false
		for _, sourceType := range material.SourceTypes {
			if sourceType == "ca-deselected" {
				has = true
			}
		}
		if !has {
			material.SourceTypes = append(material.SourceTypes, "ca-deselected")
			sort.Strings(material.SourceTypes)
		}
	}
}

// embeddedExcludedDirs are the root's virtual filesystems, never scanned.
var embeddedExcludedDirs = map[string]bool{
	"proc": true,
	"sys":  true,
	"dev":  true,
	"run":  true,
}

// walkEmbeddedBinaries scans the whole root for ELF/Mach-O/PE binaries (magic
// check) holding PEM CERTIFICATE blocks, at most 128 MiB each (PLAN section
// 4.1, --embedded). It is opt-in because it touches every regular file; only
// a file whose first bytes carry an executable magic is read in full. The
// location carries the binary's digests, like any other file.
func (s *rootScan) walkEmbeddedBinaries() {
	fileCount, entryCount := 0, 0
	_ = fs.WalkDir(s.fsys, ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		entryCount++
		if entryCount > maxEntriesPerTree {
			s.warnings.add(fmt.Sprintf("entry limit (%d) reached during embedded scan", maxEntriesPerTree))
			return fs.SkipAll
		}
		if d.IsDir() {
			if name == "." {
				return nil
			}
			if !strings.Contains(name, "/") && embeddedExcludedDirs[name] {
				return fs.SkipDir
			}
			if strings.Count(name, "/")+1 >= maxScanDepth {
				s.warnings.add(fmt.Sprintf("depth limit (%d) exceeded during embedded scan", maxScanDepth))
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || isPEMBasedPath(name) || !s.hasExecutableMagic(name) {
			// PEM-suffixed files are parsed by the other walks.
			return nil
		}
		fileCount++
		if fileCount > maxFilesPerTree {
			s.warnings.add(fmt.Sprintf("file count limit (%d) reached during embedded scan", maxFilesPerTree))
			return fs.SkipAll
		}
		data, err := s.readFile(name, maxEmbeddedFileBytes)
		if err != nil {
			return nil
		}
		// The sweep does not read this file again.
		s.collected[name] = true
		relPath := "/" + name
		sha1Value, sha256Value := digestBytes(data)
		embedded, limited := embeddedCertificateBlocks(data)
		if limited {
			s.warnings.add(fmt.Sprintf("PEM block limit (%d) reached in %s", pemScanLimit, relPath))
		}
		for index, entry := range embedded {
			material := entry.material(relPath, index+1)
			s.accumulator.add(material, certLocation{
				path:          relPath,
				sourceType:    "embedded-binary",
				trustDomain:   deriveTrustDomain(relPath),
				fileExtension: strings.TrimPrefix(strings.ToLower(path.Ext(relPath)), "."),
				sha1Value:     sha1Value,
				sha256Value:   sha256Value,
			})
		}
		return nil
	})
}

// hasExecutableMagic reads only the first bytes of a regular file to check
// for an ELF, Mach-O or PE magic.
func (s *rootScan) hasExecutableMagic(name string) bool {
	file, err := s.root.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() < 4 || info.Size() > maxEmbeddedFileBytes {
		return false
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(file, magic); err != nil {
		return false
	}
	return isExecutableBinaryMagic(magic)
}

// isPEMBasedPath reports whether a path looks like a PEM/cert file so the
// embedded walk can skip it.
func isPEMBasedPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	for _, suffix := range []string{".pem", ".crt", ".cer", ".der", ".gpg", ".pgp", ".asc", ".pub", ".p7b", ".p7c"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// isExecutableBinaryMagic checks ELF, Mach-O and PE magic numbers:
// ELF "\x7fELF", Mach-O 0xfeedface/0xfeedfacf and byte-swapped variants, PE
// "MZ".
func isExecutableBinaryMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	if data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return true
	}
	if data[0] == 'M' && data[1] == 'Z' {
		return true
	}
	macho := binaryBigEndianUint32(data[:4])
	switch macho {
	case 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE:
		return true
	}
	return false
}

func binaryBigEndianUint32(data []byte) uint32 {
	return uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
}
