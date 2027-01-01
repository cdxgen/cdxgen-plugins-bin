package main

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// The sweep of the whole tree. The coverage table names the places trust
// material usually lives; the sweep reads what lies anywhere else. Its choice
// of files, its depth limit and the sourceType it gives a file are those of
// cdxgen's lib/inventory/rootfsCerts.js, so the two readers list the same
// certificates, keystores and private keys. A file with a certificate or
// keystore name is read in full, any other only when its first bytes name key
// material. The private key directories of the system are read, and so are dev
// and run of an unpacked tree. Only the kernel's own file systems are left
// out.

// keyMaterialHeadBytes is how much of a file without a certificate name is
// read to decide whether it is read in full.
const keyMaterialHeadBytes = 4096

// kernelDirs are the kernel's file systems at the root. They hold no
// certificates, and on a live root their entries alone can use up the entry
// limit of the sweep.
var kernelDirs = map[string]bool{"proc": true, "sys": true}

// sweepTree walks the whole root once and reads every file the table walks
// have not collected.
func (s *rootScan) sweepTree() {
	fileCount, entryCount := 0, 0
	_ = fs.WalkDir(s.fsys, ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || name == "." {
			return nil
		}
		entryCount++
		if entryCount > maxEntriesPerTree {
			s.warnings.add(fmt.Sprintf("entry limit (%d) reached in /", maxEntriesPerTree))
			return fs.SkipAll
		}
		if d.IsDir() {
			if kernelDirs[name] {
				return fs.SkipDir
			}
			if strings.Count(name, "/")+1 >= maxSweepDepth {
				s.warnings.add(fmt.Sprintf("depth limit (%d) exceeded in /", maxSweepDepth))
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || s.collected[name] {
			return nil
		}
		if !isNamedCertificateFile(name) && !s.headNamesKeyMaterial(name) {
			return nil
		}
		fileCount++
		if fileCount > maxFilesPerTree {
			s.warnings.add(fmt.Sprintf("file count limit (%d) reached in /", maxFilesPerTree))
			return fs.SkipAll
		}
		s.collectSwept(name)
		return nil
	})
}

// isNamedCertificateFile reports whether a file name says it holds
// certificates or keys, which can follow a preamble ("Bag Attributes", the
// output of openssl x509 -text). Letter case does not matter.
func isNamedCertificateFile(name string) bool {
	base := strings.ToLower(path.Base(name))
	if isJavaKeystoreName(base) {
		return true
	}
	for _, suffix := range []string{".pem", ".crt", ".cer", ".cert", ".der", ".p7b", ".p7c", ".p12", ".pfx", ".jks", ".jceks", ".truststore", ".key", p11KitSuffix} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

// headNamesKeyMaterial reads the first bytes of a file and applies
// looksLikeKeyMaterial to them.
func (s *rootScan) headNamesKeyMaterial(name string) bool {
	return s.headMatches(name, looksLikeKeyMaterial)
}

// headHoldsPackageKey reports whether the first bytes of a file in a keyring
// directory name key material or hold the text form of a key, which can follow
// a comment.
func (s *rootScan) headHoldsPackageKey(name string) bool {
	return s.headMatches(name, func(head []byte) bool {
		return looksLikeKeyMaterial(head) || holdsPackageKeyText(head)
	})
}

// headMatches applies a check to the first bytes of a regular file.
func (s *rootScan) headMatches(name string, matches func([]byte) bool) bool {
	file, err := s.root.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	head := make([]byte, min(info.Size(), keyMaterialHeadBytes))
	defer clear(head)
	read, err := io.ReadFull(file, head)
	if err != nil && read == 0 {
		return false
	}
	return matches(head[:read])
}

// collectSwept reads one file of the sweep for certificates, keystores and
// private keys. A file that only talks about PEM blocks, as documentation
// does, is dropped unless a certificate in it can be read. A damaged
// certificate beside a private key is left out, as cdxgen leaves it out.
// OpenPGP public keys are left to the table: cdxgen reads the ones elsewhere
// itself, and a second material for the same key would become a second
// component there.
func (s *rootScan) collectSwept(name string) {
	data := s.loadFile(name)
	if data == nil {
		return
	}
	// Decided before parsing, which clears private key blocks.
	mentionOnly := onlyMentionsPEM(data)
	warnings := &warningList{}
	entries := parseFileMaterials(data, "/"+name, sweepSourceType(name), warnings)
	if mentionOnly && !hasReadableCertificate(entries) {
		return
	}
	s.warnings.add(warnings.items...)
	holdsKey := slices.ContainsFunc(entries, func(entry parsedEntry) bool {
		return entry.material.Kind == "private-key"
	})
	s.addEntries(slices.DeleteFunc(entries, func(entry parsedEntry) bool {
		unreadable := entry.material.Kind == "certificate" && entry.material.Readable != nil
		return entry.material.Kind == "public-key" || (holdsKey && unreadable)
	}))
}

func hasReadableCertificate(entries []parsedEntry) bool {
	for _, entry := range entries {
		if entry.material.Kind == "certificate" && entry.material.Readable == nil {
			return true
		}
	}
	return false
}

// onlyMentionsPEM reports whether data holds the text of a PEM marker but does
// not start like key material and has no BEGIN marker on a line of its own.
func onlyMentionsPEM(data []byte) bool {
	begin := []byte("-----BEGIN ")
	if !bytes.Contains(data, begin) || looksLikeKeyMaterial(data[:min(len(data), keyMaterialHeadBytes)]) {
		return false
	}
	rest := data
	for len(rest) > 0 {
		line := rest
		if end := bytes.IndexAny(rest, "\r\n"); end >= 0 {
			line, rest = rest[:end], rest[end+1:]
		} else {
			rest = nil
		}
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, begin) && bytes.Index(line[len(begin):], []byte("-----")) == len(line)-len(begin)-5 {
			return false
		}
	}
	return true
}

// sweepSourceType is the sourceType of a file found outside the coverage
// table, by the rules of deriveCryptoSourceType in cdxgen. name is relative to
// the root, without a leading slash.
func sweepSourceType(name string) string {
	switch deriveTrustDomain(name) {
	case domainCAStore:
		return "ca-store"
	case domainDistrusted:
		return "ca-blocklist"
	}
	if pathInLocation(name, "certifi", false) || pathInLocation(name, "botocore", false) {
		return "language-bundle"
	}
	for _, server := range []string{"nginx", "apache2", "httpd", "haproxy", "letsencrypt", "kubernetes", "docker", "containerd"} {
		if strings.Contains("/"+name, "/etc/"+server+"/") {
			return "server-config"
		}
	}
	lower := strings.ToLower(name)
	for _, suffix := range []string{".jks", ".jceks", ".p12", ".pfx", ".truststore"} {
		if strings.HasSuffix(lower, suffix) {
			return "java-truststore"
		}
	}
	if strings.Contains(name, "cacerts") {
		return "java-truststore"
	}
	return "generic"
}
