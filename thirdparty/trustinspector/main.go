// x509negativeserial=1 lets crypto/x509 parse certificates with a negative
// serial number, which Go has rejected since 1.23 but OpenSSL, Java and the
// CA stores that ship them still accept. trustinspector inventories what is
// there, so one such certificate must not hide itself, or a whole keystore.
//go:debug x509negativeserial=1

package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	// The maintained ProtonMail fork of x/crypto/openpgp: x/crypto's copy is
	// frozen and its OpenPGP implementation carries an unfixed advisory
	// (GO-2026-5932) with no fixed version to move to.
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// trustMaterial is one finding. report-2 keeps every report-1 key with the
// same meaning and adds certificate identity, extension and location fields
// (all omitempty, so nothing moves for a report-1 consumer).
type trustMaterial struct {
	Kind          string     `json:"kind"`
	Path          string     `json:"path"`
	Paths         []string   `json:"paths,omitempty"`
	Name          string     `json:"name,omitempty"`
	TrustDomain   string     `json:"trustDomain,omitempty"`
	SourceType    string     `json:"sourceType,omitempty"`
	SourceTypes   []string   `json:"sourceTypes,omitempty"`
	FileExtension string     `json:"fileExtension,omitempty"`
	SHA1          string     `json:"sha1,omitempty"`
	SHA256        string     `json:"sha256,omitempty"`
	KeyID         string     `json:"keyId,omitempty"`
	Algorithm     string     `json:"algorithm,omitempty"`
	KeyStrength   int        `json:"keyStrength,omitempty"`
	CreatedAt     string     `json:"createdAt,omitempty"`
	ExpiresAt     string     `json:"expiresAt,omitempty"`
	Fingerprint   string     `json:"fingerprint,omitempty"`
	UserIDs       []string   `json:"userIds,omitempty"`
	Subject       string     `json:"subject,omitempty"`
	Issuer        string     `json:"issuer,omitempty"`
	Serial        string     `json:"serial,omitempty"`
	SerialHex     string     `json:"serialHex,omitempty"`
	Format        string     `json:"format,omitempty"`
	Properties    []property `json:"properties,omitempty"`

	// report-2 certificate identity. certificate is the parsed certificate
	// kept for issuer linking; it is never serialized.
	CertSHA256       string `json:"certSha256,omitempty"`
	SPKISHA256       string `json:"spkiSha256,omitempty"`
	SPKISHA256Base64 string `json:"spkiSha256Base64,omitempty"`
	CertVersion      int    `json:"version,omitempty"`
	IsCA             *bool  `json:"isCA,omitempty"`
	SelfSigned       *bool  `json:"selfSigned,omitempty"`
	// SelfSignedUnverified marks a selfSigned decided by the self-issued
	// fallback because the signature could not be checked (PLAN 2.5).
	SelfSignedUnverified bool     `json:"selfSignedUnverified,omitempty"`
	Role                 string   `json:"role,omitempty"`
	PathLen              *int     `json:"pathLen,omitempty"`
	SubjectKeyId         string   `json:"subjectKeyId,omitempty"`
	AuthorityKeyId       string   `json:"authorityKeyId,omitempty"`
	Issuers              []string `json:"issuers,omitempty"`
	// IssuersUnverified lists parents whose names and key identifiers chain
	// but whose signature on this certificate could not be checked.
	IssuersUnverified []string `json:"issuersUnverified,omitempty"`
	HostStores        []string `json:"hostStores,omitempty"`
	// KeyName names the public key ("RSA-2048", "ECDSA-P256", "ML-DSA-65",
	// or the dotted OID when unknown); KeyBits is its size, absent for
	// post-quantum keys; KeyAlgorithmOid is the SPKI algorithm OID.
	// KeyParameterSet names the parameter set a stateful key states in its
	// key body ("LMS_SHA256_M32_H5", "XMSS-SHA2_10_256", "XMSSMT-
	// SHA2_20/2_256"), the identity the shared table's rows key on;
	// absent for algorithms whose SPKI states the set.
	KeyName         string `json:"keyName,omitempty"`
	KeyBits         int    `json:"keyBits,omitempty"`
	KeyAlgorithmOid string `json:"keyAlgorithmOid,omitempty"`
	KeyParameterSet string `json:"keyParameterSet,omitempty"`

	// report-2 certificate extensions and URLs.
	KeyUsage               []string `json:"keyUsage,omitempty"`
	ExtKeyUsage            []string `json:"extKeyUsage,omitempty"`
	SignatureAlgorithm     string   `json:"signatureAlgorithm,omitempty"`
	SignatureAlgorithmOid  string   `json:"signatureAlgorithmOid,omitempty"`
	DNSNames               []string `json:"dnsNames,omitempty"`
	DNSNamesTruncated      bool     `json:"dnsNamesTruncated,omitempty"`
	OCSPServers            []string `json:"ocspServers,omitempty"`
	IssuingCertificateURLs []string `json:"issuingCertificateUrls,omitempty"`
	CRLDistributionPoints  []string `json:"crlDistributionPoints,omitempty"`
	PolicyOIDs             []string `json:"policyOids,omitempty"`
	HasNameConstraints     bool     `json:"hasNameConstraints,omitempty"`
	// ParseIssues lists why crypto/x509 refused a certificate that was still
	// read, or what is wrong with one it accepted (fixed codes, never parser
	// text); Readable is false, and only then present, for an entry that could
	// not be read at all.
	ParseIssues []string `json:"parseIssues,omitempty"`
	Readable    *bool    `json:"readable,omitempty"`
	// RSAPublicExponent is the public exponent of an RSA or RSA-PSS key as a
	// decimal string, or "oversized" past 4096 bits.
	RSAPublicExponent string `json:"rsaPublicExponent,omitempty"`
	// PrivateKeyEntries counts the private-key entries of a keystore; the
	// entries themselves are never read.
	PrivateKeyEntries int `json:"privateKeyEntries,omitempty"`
	// SecretKeyEntries counts the secret-key entries of a keystore (the
	// PKCS#12 secret-key bags, OID 1.2.840.113549.1.12.10.1.5, that keytool
	// -genseckey writes). SecretKeyAlgorithm and SecretKeySize describe them
	// when the store was opened and every readable secret key carries the
	// same algorithm (for example AES and 256); the key bytes are decrypted
	// only to read that algorithm identifier and are then zeroed, never
	// decoded or reported.
	SecretKeyEntries   int    `json:"secretKeyEntries,omitempty"`
	SecretKeyAlgorithm string `json:"secretKeyAlgorithm,omitempty"`
	SecretKeySize      int    `json:"secretKeySize,omitempty"`
	// KeyPairings pairs each private-key entry of a keystore with its
	// certificate (see keystoreKeyPair). Every entry yields one row, with
	// certSha256 absent when there is no certificate for it. The key is never
	// decrypted or exported.
	KeyPairings           []keystoreKeyPair `json:"keyPairings,omitempty"`
	TrustAcceptedPurposes []string          `json:"trustAcceptedPurposes,omitempty"`
	TrustRejectedPurposes []string          `json:"trustRejectedPurposes,omitempty"`

	// Curve is the elliptic curve an OpenPGP public-key or a private-key
	// material's key works on ("Ed25519", "P-256"), when the key material
	// reveals one.
	Curve string `json:"curve,omitempty"`
	// A private-key material carries KeyName, KeyBits, KeyAlgorithmOid,
	// Curve and, when the file holds the public key, SPKISHA256. KeyEncrypted
	// is set when the container says whether the key is encrypted, and the
	// fields after it describe that encryption, not the key.
	KeyEncrypted           *bool  `json:"keyEncrypted,omitempty"`
	EncryptionAlgorithmOid string `json:"encryptionAlgorithmOid,omitempty"`
	KDF                    string `json:"kdf,omitempty"`
	Cipher                 string `json:"cipher,omitempty"`
	PRF                    string `json:"prf,omitempty"`
	KDFIterations          int64  `json:"kdfIterations,omitempty"`

	node *certNode `json:"-"`
	// dedupID overrides the dedup identity of materials that have no
	// digest of their own (several private keys in one file).
	dedupID string `json:"-"`
}

type pathInspection struct {
	Path       string     `json:"path"`
	Properties []property `json:"properties,omitempty"`
}

type hostFinding struct {
	Kind        string     `json:"kind"`
	Name        string     `json:"name,omitempty"`
	Path        string     `json:"path,omitempty"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	SHA256      string     `json:"sha256,omitempty"`
	Properties  []property `json:"properties,omitempty"`
}

// reportOptions records the scan options that produced the report.
type reportOptions struct {
	Embedded  bool     `json:"embedded"`
	ExtraDirs []string `json:"extraDirs,omitempty"`
}

type output struct {
	// Envelope: schema, tool and toolVersion identify the report shape and
	// the binary that produced it. The payload keys below stay at the top
	// level so existing consumers keep parsing unchanged.
	Schema      string `json:"schema"`
	Tool        string `json:"tool"`
	ToolVersion string `json:"toolVersion"`
	// Features names additive capabilities of this binary, so a consumer can
	// tell it from an older one that shares the schema.
	Features     []string         `json:"features,omitempty"`
	Options      *reportOptions   `json:"options,omitempty"`
	Materials    []trustMaterial  `json:"materials,omitempty"`
	Inspections  []pathInspection `json:"inspections,omitempty"`
	HostFindings []hostFinding    `json:"hostFindings,omitempty"`
	Warnings     []string         `json:"warnings,omitempty"`
}

// trustInspectorSchemaVersion is bumped whenever the output shape changes.
const trustInspectorSchemaVersion = "trustinspector/report-2"

// reportFeatures is stamped on every report. certificate-parse-issues: every
// certificate entry gives a material, with parseIssues for the ones crypto/x509
// refuses and readable=false for the ones that cannot be read at all.
// certificate-key-parameter-sets: stateful certificate entries name the
// parameter set their key body states.
var reportFeatures = []string{"certificate-parse-issues", "certificate-key-parameter-sets"}

// version is injected at build time (-X main.version=...); "dev" marks a
// binary built without the injection.
var version = "dev"

// Exit codes follow the suite convention kosi documents: 0 success,
// 2 usage error, 3 runtime error. 1 is reserved for expectations failures,
// which trustinspector has no gate of.
const (
	exitOK      = 0
	exitUsage   = 2
	exitRuntime = 3
)

var windowsPowerShellJSONRunner = runWindowsPowerShellJSON
var commandRunner = runCommand

// usageError marks a mistake in how the tool was invoked: an unparseable
// flag or a missing argument.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }

// repeatableFlag collects repeated string flags (--extra-dir).
type repeatableFlag []string

func (r *repeatableFlag) String() string { return strings.Join(*r, ",") }
func (r *repeatableFlag) Set(value string) error {
	*r = append(*r, value)
	return nil
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version":
			fmt.Printf("trustinspector-cdxgen %s\n", version)
			os.Exit(exitOK)
		case "help", "--help", "-h":
			printUsage()
			os.Exit(exitOK)
		}
	}
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(exitUsage)
	}

	var err error
	switch os.Args[1] {
	case "rootfs":
		err = runRootfs(os.Args[2:])
	case "paths":
		err = runPaths(os.Args[2:])
	case "host":
		err = runHost(os.Args[2:])
	case "certs":
		err = runCerts(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "trustinspector-cdxgen: unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(exitUsage)
	}
	if errors.Is(err, flag.ErrHelp) {
		printUsage()
		os.Exit(exitOK)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		var ue *usageError
		if errors.As(err, &ue) {
			os.Exit(exitUsage)
		}
		os.Exit(exitRuntime)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Usage: trustinspector-cdxgen <command> [options]

Commands:
  rootfs <dir>            inspect trust material in an unpacked root filesystem
  certs [options] <file>  parse exactly the given certificate files
  paths [paths]           inspect selected binaries/apps on the current platform
  host                    inspect host trust posture on the current platform
  version                 print the tool version

rootfs options:
  --embedded              scan ELF/Mach-O/PE binaries for embedded PEM certificates
  --extra-dir <rel>       also scan this directory relative to the root (repeatable)

certs options:
  --stdin                 read newline-delimited paths from stdin
  --embedded              scan the given files for embedded PEM certificates
  --root <dir>            report paths relative to this directory (leading /)

Exit codes: 0 success; 2 usage error; 3 runtime error.`)
}

func runRootfs(args []string) error {
	flags := flag.NewFlagSet("rootfs", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	embedded := flags.Bool("embedded", false, "scan binaries for embedded PEM certificates")
	var extraDirs repeatableFlag
	flags.Var(&extraDirs, "extra-dir", "additional directory to scan, relative to the root (repeatable)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err: err}
	}
	if err := rejectTrailingFlags(flags.Args()); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return &usageError{err: errors.New("rootfs requires exactly one target directory")}
	}
	for _, dir := range extraDirs {
		if err := validateExtraDir(dir); err != nil {
			return &usageError{err: err}
		}
	}
	materials, warnings, err := scanRootfsTrustMaterials(flags.Arg(0), scanOptions{Embedded: *embedded, ExtraDirs: extraDirs})
	if err != nil {
		return err
	}
	return writeJSON(output{
		Options:   &reportOptions{Embedded: *embedded, ExtraDirs: uniqueSortedStrings(extraDirs)},
		Materials: materials,
		Warnings:  warnings,
	})
}

// validateExtraDir rejects --extra-dir values that escape the scanned root.
func validateExtraDir(dir string) error {
	slash := filepath.ToSlash(dir)
	clean := path.Clean(slash)
	if dir == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") ||
		path.IsAbs(slash) || filepath.IsAbs(dir) || filepath.VolumeName(dir) != "" {
		return fmt.Errorf("extra dir %q must be a relative path inside the root", dir)
	}
	return nil
}

// rejectTrailingFlags reports a usage error for a flag given after the first
// positional argument, which Go's flag package would otherwise take as a file
// name (certs a.pem --root r would read files "--root" and "r").
func rejectTrailingFlags(args []string) error {
	for _, arg := range args {
		if len(arg) > 1 && strings.HasPrefix(arg, "-") {
			return &usageError{err: fmt.Errorf("flag %s must come before the file arguments", arg)}
		}
	}
	return nil
}

// runCerts parses exactly the given files (PLAN section 3): same parsers as
// rootfs, sourceType generic, and with --root the reported paths are
// relative to that directory.
func runCerts(args []string) error {
	flags := flag.NewFlagSet("certs", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stdin := flags.Bool("stdin", false, "read newline-delimited paths from stdin")
	embedded := flags.Bool("embedded", false, "scan the given files for embedded PEM certificates")
	root := flags.String("root", "", "report paths relative to this directory")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err: err}
	}
	if err := rejectTrailingFlags(flags.Args()); err != nil {
		return err
	}
	paths := uniqueSortedStrings(flags.Args())
	if *stdin {
		stdinPaths, err := readLines(os.Stdin)
		if err != nil {
			return err
		}
		paths = uniqueSortedStrings(append(paths, stdinPaths...))
	}
	if len(paths) == 0 {
		return writeJSON(output{Options: &reportOptions{Embedded: *embedded}})
	}
	if *root != "" {
		if info, err := os.Stat(*root); err != nil || !info.IsDir() {
			return fmt.Errorf("--root %s is not a directory", *root)
		}
	}
	accumulator := newMaterialAccumulator()
	warnings := &warningList{}
	limit := maxMaterialFileBytes
	if *embedded {
		limit = maxEmbeddedFileBytes
	}
	for _, name := range paths {
		// Regular files only, read with a cap: a FIFO or device named here
		// must not block the run, nor a huge file exhaust memory.
		data, err := readHostFile(name, limit)
		if errors.Is(err, errFileTooLarge) {
			warnings.add(fmt.Sprintf("file over %d MiB skipped: %s", limit>>20, name))
		}
		if err != nil || len(data) == 0 {
			continue
		}
		displayPath := displayPathCerts(name, *root)
		if *embedded && isExecutableBinaryMagic(data) {
			sha1Value, sha256Value := digestBytes(data)
			embedded, limited := embeddedCertificateBlocks(data)
			if limited {
				warnings.add(fmt.Sprintf("PEM block limit (%d) reached in %s", pemScanLimit, displayPath))
			}
			for index, entry := range embedded {
				material := entry.material(displayPath, index+1)
				accumulator.add(material, certLocation{path: displayPath, sourceType: "generic", sha1Value: sha1Value, sha256Value: sha256Value})
			}
			continue
		}
		if int64(len(data)) > maxMaterialFileBytes {
			warnings.add(fmt.Sprintf("file over %d MiB skipped: %s", maxMaterialFileBytes>>20, name))
			continue
		}
		for _, entry := range parseFileMaterials(data, displayPath, "generic", warnings) {
			accumulator.add(entry.material, entry.location)
		}
	}
	materials := accumulator.resolve()
	warnings.add(limitPurposes(materials)...)
	if issuerWarnings := linkIssuers(materials, accumulator.certs); len(issuerWarnings) > 0 {
		warnings.add(issuerWarnings...)
	}
	return writeJSON(output{
		Options:   &reportOptions{Embedded: *embedded},
		Materials: materials,
		Warnings:  warnings.list(),
	})
}

// displayPathCerts resolves the reported path for certs mode: relative to
// --root with a leading slash when given, otherwise the path as passed.
func displayPathCerts(path, root string) string {
	if root == "" {
		return path
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return path
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(absPath)
	}
	return "/" + filepath.ToSlash(rel)
}

func runPaths(args []string) error {
	flags := flag.NewFlagSet("paths", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stdin := flags.Bool("stdin", false, "read newline-delimited paths from stdin")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err: err}
	}
	paths := uniqueSortedStrings(flags.Args())
	if *stdin {
		stdinPaths, err := readLines(os.Stdin)
		if err != nil {
			return err
		}
		paths = uniqueSortedStrings(append(paths, stdinPaths...))
	}
	if len(paths) == 0 {
		return writeJSON(output{})
	}

	var inspections []pathInspection
	switch runtime.GOOS {
	case "darwin":
		inspections = inspectDarwinPaths(paths)
	case "windows":
		inspections = inspectWindowsPaths(paths)
	default:
		inspections = nil
	}
	return writeJSON(output{Inspections: inspections})
}

func runHost(args []string) error {
	flags := flag.NewFlagSet("host", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err: err}
	}
	var findings []hostFinding
	var materials []trustMaterial
	var warnings []string
	switch runtime.GOOS {
	case "darwin":
		findings = inspectDarwinHost()
		materials, warnings = inspectDarwinHostTrustMaterials()
	case "windows":
		findings = inspectWindowsHost()
		materials, warnings = inspectWindowsHostTrustMaterials()
	default:
		// Linux: the host scan is a rootfs scan of /, without --embedded
		// (PLAN section 4.2).
		var err error
		if materials, warnings, err = inspectLinuxHostTrustMaterials("/"); err != nil {
			warnings = append(warnings, fmt.Sprintf("host scan: %v", err))
		}
	}
	return writeJSON(output{Materials: materials, HostFindings: findings, Warnings: warnings})
}

// writeJSON stamps the schema, tool and version envelope onto the report
// without moving the payload keys, so existing consumers keep working.
func writeJSON(out output) error {
	writeWarningLines(os.Stderr, out.Warnings)
	return writeJSONTo(os.Stdout, out)
}

// writeWarningLines writes the envelope warnings for programs that do not look
// into the report. Each of them means that the result is not complete.
func writeWarningLines(w io.Writer, warnings []string) {
	for _, warning := range warnings {
		if fields, err := json.Marshal(map[string]string{"message": warning}); err == nil {
			fmt.Fprintf(w, "cdxgen-warning: trust-materials-incomplete %s\n", fields)
		}
	}
}

// writeJSONTo writes the stamped report to w through the streaming walker
// with HTML escaping off, as the report has always been encoded. The
// materials, inspections, hostFindings and warnings arrays are written one
// element at a time, so a host with a large CA store never holds a second,
// encoded copy of the whole report.
func writeJSONTo(w io.Writer, out output) error {
	out.Schema = trustInspectorSchemaVersion
	out.Tool = "trustinspector-cdxgen"
	out.ToolVersion = version
	out.Features = reportFeatures
	return writeJSONStream(w, &out, false)
}

func readLines(r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	var lines []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

func digestBytes(data []byte) (string, string) {
	sha1Sum := sha1.Sum(data)
	sha256Sum := sha256.Sum256(data)
	return hex.EncodeToString(sha1Sum[:]), hex.EncodeToString(sha256Sum[:])
}

func sha256SumBytes(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func sha256SumHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// deriveTrustDomain labels the trust domain a material's path belongs to:
// the trustDomain of the first coverage-table row (rootfs.go) whose location
// holds the path, with pathInLocation's whole-directory match for a
// directory row and the file-name match for an isFile row, and generic when
// no row does. Every backslash in the path reads as a separator on every
// platform, so a Windows-spelled path matches the same rows as its
// slash-spelled form. The rest of the spelling is compared as written, so an
// upper-case spelling of a row reads generic. A path outside the rows never
// carries a domain, whatever its directory is named, so a project directory
// named keyrings, apt, rpm-gpg, distribution-gpg-keys, apk/keys or
// ca-certificates stays generic.
func deriveTrustDomain(path string) string {
	slashPath := strings.ReplaceAll(path, "\\", "/")
	for _, candidate := range candidateDirs() {
		if candidate.trustDomain == "" {
			continue
		}
		if pathInLocation(slashPath, filepath.ToSlash(candidate.rel), candidate.isFile) {
			return candidate.trustDomain
		}
	}
	return "generic"
}

// pathInLocation reports whether a path lies inside location: with separators
// normalised to /, location appears in the path as whole path elements,
// preceded by the start of the path or a slash and followed by a slash or the
// end of the path, compared as the path is spelled. For a directory row that
// places the path inside the directory; for an isFile row the match must end
// the path, so the path names the file. etc/ssl/certs therefore matches
// /etc/ssl/certs/ca-certificates.crt and etc/ssl/cert.pem names the isFile
// row, while etc/ssl/cert.pem/x and x/etc/pki/ca-trust-backup/a.pem do not
// match.
func pathInLocation(path, location string, isFile bool) bool {
	if location == "" || len(path) < len(location) {
		return false
	}
	for from := 0; ; {
		offset := strings.Index(path[from:], location)
		if offset < 0 {
			return false
		}
		from += offset
		after := from + len(location)
		if (from == 0 || path[from-1] == '/') && (after == len(path) || (!isFile && path[after] == '/')) {
			return true
		}
		from++
	}
}

func parseOpenPGPMaterials(data []byte, relPath, sha1Value, sha256Value, trustDomain, sourceType, fileExtension string) []trustMaterial {
	entities, err := readOpenPGPEntities(data)
	if err != nil || len(entities) == 0 {
		return nil
	}
	var materials []trustMaterial
	for _, entity := range entities {
		materials = append(materials, trustMaterial{
			Kind:          "public-key",
			Path:          relPath,
			Name:          filepath.Base(relPath),
			TrustDomain:   trustDomain,
			SourceType:    sourceType,
			FileExtension: firstNonEmpty(fileExtension, "gpg"),
			SHA1:          sha1Value,
			SHA256:        sha256Value,
			KeyID:         entity.KeyID,
			Algorithm:     entity.Algorithm,
			Curve:         entity.Curve,
			KeyStrength:   entity.KeyStrength,
			CreatedAt:     entity.CreatedAt,
			ExpiresAt:     entity.ExpiresAt,
			Fingerprint:   entity.Fingerprint,
			UserIDs:       entity.UserIDs,
		})
	}
	return materials
}

type openPGPEntity struct {
	Fingerprint string
	KeyID       string
	Algorithm   string
	// Curve is the elliptic curve of the key ("Ed25519", "P-256", ...),
	// empty for a key that works on no curve.
	Curve       string
	KeyStrength int
	CreatedAt   string
	ExpiresAt   string
	UserIDs     []string
}

// maxOpenPGPKeys bounds the keys read from one file.
const maxOpenPGPKeys = 20000

// readOpenPGPEntities reads the public keys of a binary keyring, or of every
// armoured public key block of a text file. A key that cannot be read is left
// out and does not hide the others.
func readOpenPGPEntities(data []byte) ([]openPGPEntity, error) {
	var entities []openPGPEntity
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		eachPEMBlock(data, func(block pemBlock) {
			if block.typ != "PGP PUBLIC KEY BLOCK" {
				return
			}
			armored, err := armor.Decode(bytes.NewReader(block.text))
			if err != nil {
				return
			}
			if decoded, err := io.ReadAll(armored.Body); err == nil {
				entities = appendOpenPGPEntities(entities, decoded)
			}
		})
	} else {
		entities = appendOpenPGPEntities(nil, data)
	}
	if len(entities) == 0 {
		return nil, errors.New("no OpenPGP entities found")
	}
	for index := range entities {
		entities[index].UserIDs = uniqueSortedStrings(entities[index].UserIDs)
	}
	return entities, nil
}

// The OpenPGP packets of a key (RFC 9580 section 5).
const (
	openPGPSecretKey    = 5
	openPGPPublicKey    = 6
	openPGPSecretSubkey = 7
	openPGPUserID       = 13
	openPGPPublicSubkey = 14
	openPGPSignature    = 2
)

// appendOpenPGPEntities appends the public keys of a sequence of OpenPGP
// packets.
func appendOpenPGPEntities(entities []openPGPEntity, data []byte) []openPGPEntity {
	reader := packet.NewOpaqueReader(bytes.NewReader(data))
	// current is the key the user ids and signatures that follow belong to,
	// nil after a key that could not be read.
	var current *openPGPEntity
	for len(entities) < maxOpenPGPKeys {
		opaque, err := reader.Next()
		if err != nil {
			// The end of the data, or something that is not a packet.
			break
		}
		switch opaque.Tag {
		case openPGPSecretKey, openPGPSecretSubkey:
			current = nil
		case openPGPPublicKey, openPGPPublicSubkey:
			current = nil
			if entity, ok := readOpenPGPKey(opaque); ok {
				entities = append(entities, entity)
				current = &entities[len(entities)-1]
			}
		case openPGPUserID:
			if current != nil {
				current.UserIDs = append(current.UserIDs, strings.TrimSpace(string(opaque.Contents)))
			}
		case openPGPSignature:
			if current == nil {
				continue
			}
			parsed, err := opaque.Parse()
			signature, ok := parsed.(*packet.Signature)
			if err == nil && ok && signature.KeyLifetimeSecs != nil && *signature.KeyLifetimeSecs > 0 {
				expires := currentCreatedAt(current.CreatedAt).Add(time.Duration(*signature.KeyLifetimeSecs) * time.Second)
				current.ExpiresAt = expires.UTC().Format(time.RFC3339)
			}
		}
	}
	return entities
}

// readOpenPGPKey describes one public key packet. A version 4 key that
// go-crypto refuses to use, such as an RSA key with an exponent wider than 31
// bits, is described from the octets of the packet.
func readOpenPGPKey(opaque *packet.OpaquePacket) (openPGPEntity, bool) {
	body := opaque.Contents
	parsed, err := opaque.Parse()
	if key, ok := parsed.(*packet.PublicKey); ok && err == nil {
		curve, _ := openPGPCurve(key)
		return openPGPEntity{
			Fingerprint: strings.ToUpper(hex.EncodeToString(key.Fingerprint[:])),
			KeyID:       fmt.Sprintf("%016X", key.KeyId),
			Algorithm:   publicKeyAlgorithm(key.PubKeyAlgo),
			Curve:       curve.name,
			KeyStrength: openPGPKeyStrength(key),
			CreatedAt:   key.CreationTime.UTC().Format(time.RFC3339),
		}, true
	}
	if len(body) < 8 || len(body) > 0xffff || body[0] != 4 {
		return openPGPEntity{}, false
	}
	algorithm := packet.PublicKeyAlgorithm(body[5])
	integers := 0
	switch algorithm {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		integers = 2
	case packet.PubKeyAlgoElGamal:
		integers = 3
	case packet.PubKeyAlgoDSA:
		integers = 4
	default:
		return openPGPEntity{}, false
	}
	// The key is its algorithm's count of multiprecision integers and nothing
	// else; the first is the modulus or the prime.
	rest := body[6:]
	for range integers {
		if len(rest) < 2 {
			return openPGPEntity{}, false
		}
		size := (int(binary.BigEndian.Uint16(rest)) + 7) / 8
		if size == 0 || len(rest) < 2+size {
			return openPGPEntity{}, false
		}
		rest = rest[2+size:]
	}
	if len(rest) > 0 {
		return openPGPEntity{}, false
	}
	// RFC 9580 section 5.5.4.2.
	digest := sha1.Sum(append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...))
	fingerprint := strings.ToUpper(hex.EncodeToString(digest[:]))
	return openPGPEntity{
		Fingerprint: fingerprint,
		KeyID:       fingerprint[24:],
		Algorithm:   publicKeyAlgorithm(algorithm),
		KeyStrength: int(binary.BigEndian.Uint16(body[6:])),
		CreatedAt:   time.Unix(int64(binary.BigEndian.Uint32(body[1:])), 0).UTC().Format(time.RFC3339),
	}, true
}

func currentCreatedAt(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// openPGPAlgorithm is how the report names one OpenPGP public-key algorithm.
type openPGPAlgorithm struct {
	name string
	// postQuantum marks the ML-DSA, SLH-DSA and ML-KEM algorithms, whose key
	// size is not a strength comparable with a classical one.
	postQuantum bool
}

// openPGPAlgorithms names the packet.PublicKeyAlgorithm constants of the
// go-crypto version this module vendors. Ids 1 to 28 are those of RFC 4880
// and RFC 9580; ids 30 to 36 are the post-quantum algorithms of
// draft-ietf-openpgp-pqc. ML-KEM and ML-DSA carry both of their component
// schemes, SLH-DSA carries its parameter set.
var openPGPAlgorithms = map[packet.PublicKeyAlgorithm]openPGPAlgorithm{
	packet.PubKeyAlgoRSA:             {name: "RSA"},
	packet.PubKeyAlgoRSAEncryptOnly:  {name: "RSA"},
	packet.PubKeyAlgoRSASignOnly:     {name: "RSA"},
	packet.PubKeyAlgoElGamal:         {name: "ElGamal"},
	packet.PubKeyAlgoDSA:             {name: "DSA"},
	packet.PubKeyAlgoECDH:            {name: "ECDH"},
	packet.PubKeyAlgoECDSA:           {name: "ECDSA"},
	packet.PubKeyAlgoEdDSA:           {name: "EdDSA"},
	packet.PubKeyAlgoX25519:          {name: "X25519"},
	packet.PubKeyAlgoX448:            {name: "X448"},
	packet.PubKeyAlgoEd25519:         {name: "Ed25519"},
	packet.PubKeyAlgoEd448:           {name: "Ed448"},
	packet.PubKeyAlgoMldsa65Ed25519:  {name: "ML-DSA-65+Ed25519", postQuantum: true},
	packet.PubKeyAlgoMldsa87Ed448:    {name: "ML-DSA-87+Ed448", postQuantum: true},
	packet.PubKeyAlgoSlhdsaShake128s: {name: "SLH-DSA-SHAKE-128s", postQuantum: true},
	packet.PubKeyAlgoSlhdsaShake128f: {name: "SLH-DSA-SHAKE-128f", postQuantum: true},
	packet.PubKeyAlgoSlhdsaShake256s: {name: "SLH-DSA-SHAKE-256s", postQuantum: true},
	packet.PubKeyAlgoMlkem768X25519:  {name: "ML-KEM-768+X25519", postQuantum: true},
	packet.PubKeyAlgoMlkem1024X448:   {name: "ML-KEM-1024+X448", postQuantum: true},
}

// publicKeyAlgorithm names an OpenPGP public-key algorithm. An id the table
// does not know stays "ALGO-<n>", so a future id is still visible and never
// silently renamed.
func publicKeyAlgorithm(algo packet.PublicKeyAlgorithm) string {
	if known, ok := openPGPAlgorithms[algo]; ok {
		return known.name
	}
	return fmt.Sprintf("ALGO-%d", int(algo))
}

// openPGPCurveInfo is a curve's report name, in the spelling of the
// CycloneDX cryptography registry and cdxgen's own curve names, and its field
// size in bits.
type openPGPCurveInfo struct {
	name string
	bits int
}

// openPGPCurves maps go-crypto's curve names to the report's.
var openPGPCurves = map[packet.Curve]openPGPCurveInfo{
	packet.CurveNistP256:      {"P-256", 256},
	packet.CurveNistP384:      {"P-384", 384},
	packet.CurveNistP521:      {"P-521", 521},
	packet.CurveSecP256k1:     {"secp256k1", 256},
	packet.CurveBrainpoolP256: {"brainpoolP256r1", 256},
	packet.CurveBrainpoolP384: {"brainpoolP384r1", 384},
	packet.CurveBrainpoolP512: {"brainpoolP512r1", 512},
	packet.Curve25519:         {"Curve25519", 256},
	packet.Curve448:           {"Curve448", 448},
}

// openPGPCurve names the elliptic curve an OpenPGP public key works with.
// The native v6 algorithms name their curve in the algorithm itself, and
// legacy EdDSA is implemented by go-crypto on Ed25519 alone (which it reports
// under the Montgomery name Curve25519); the others read the curve from the
// key material through go-crypto's Curve accessor.
func openPGPCurve(pk *packet.PublicKey) (openPGPCurveInfo, bool) {
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoEd25519:
		return openPGPCurveInfo{"Ed25519", 256}, true
	case packet.PubKeyAlgoX25519:
		return openPGPCurveInfo{"X25519", 256}, true
	case packet.PubKeyAlgoEd448:
		return openPGPCurveInfo{"Ed448", 456}, true
	case packet.PubKeyAlgoX448:
		return openPGPCurveInfo{"X448", 448}, true
	case packet.PubKeyAlgoECDH, packet.PubKeyAlgoECDSA:
		curve, err := pk.Curve()
		if err != nil {
			return openPGPCurveInfo{}, false
		}
		info, ok := openPGPCurves[curve]
		return info, ok
	}
	return openPGPCurveInfo{}, false
}

// openPGPKeyStrength reports the public key's size in bits, or 0 when none
// is stated. A key with a known curve reports the curve's field size (the
// wire encoding of a point BitLength measures runs one to two octets over
// it); RSA, DSA and ElGamal report go-crypto's BitLength. A post-quantum key
// states no size: its public key length is not comparable with a classical
// key size.
func openPGPKeyStrength(pk *packet.PublicKey) int {
	if known, ok := openPGPAlgorithms[pk.PubKeyAlgo]; ok && known.postQuantum {
		return 0
	}
	if curve, ok := openPGPCurve(pk); ok {
		return curve.bits
	}
	bitLength, _ := pk.BitLength()
	return int(bitLength)
}

// publicKeyType names the key's algorithm for the report. Go's table lags
// the OIDs it parses: a certificate whose key algorithm is post-quantum or a
// composite (RFC 10073) parses with UnknownPublicKeyAlgorithm, whose
// String() is "0". The key name the SPKI walk and the PQ table gave names
// the algorithm instead; that name is the dotted OID when the walk knew no
// better, and an empty string when even the OID could not be read, so the
// literal "0" never reaches the report.
func publicKeyType(algo x509.PublicKeyAlgorithm, keyName string) string {
	switch algo {
	case x509.RSA:
		return "RSA"
	case x509.DSA:
		return "DSA"
	case x509.ECDSA:
		return "ECDSA"
	case x509.Ed25519:
		return "Ed25519"
	case x509.UnknownPublicKeyAlgorithm:
		return keyName
	default:
		return algo.String()
	}
}

func certificateKeyStrength(cert *x509.Certificate) int {
	switch pub := cert.PublicKey.(type) {
	case interface{ Size() int }:
		return pub.Size() * 8
	case interface{ BitSize() int }:
		return pub.BitSize()
	default:
		return 0
	}
}

func inspectDarwinPaths(paths []string) []pathInspection {
	var inspections []pathInspection
	for _, candidate := range uniqueSortedStrings(paths) {
		normalizedCandidate, err := normalizeInspectablePath(candidate)
		if err != nil {
			continue
		}
		if _, err := os.Stat(normalizedCandidate); err != nil {
			continue
		}
		properties := uniqueProperties(append(runCodeSignInspection(normalizedCandidate), runSpctlInspection(normalizedCandidate)...))
		if len(properties) == 0 {
			continue
		}
		inspections = append(inspections, pathInspection{Path: normalizedCandidate, Properties: properties})
	}
	return inspections
}

func normalizeInspectablePath(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(absPath), nil
}

func runCodeSignInspection(path string) []property {
	stdout, stderr, err := commandRunner("codesign", "-dv", "--verbose=4", path)
	if err != nil && stderr == "" {
		return nil
	}
	return parseCodeSignOutput(firstNonEmpty(stderr, stdout))
}

func parseCodeSignOutput(output string) []property {
	var properties []property
	var authorities []string
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Identifier="):
			properties = append(properties, property{Name: "cdx:darwin:codesign:identifier", Value: strings.TrimPrefix(line, "Identifier=")})
		case strings.HasPrefix(line, "Format="):
			properties = append(properties, property{Name: "cdx:darwin:codesign:format", Value: strings.TrimPrefix(line, "Format=")})
		case strings.HasPrefix(line, "TeamIdentifier="):
			value := strings.TrimPrefix(line, "TeamIdentifier=")
			properties = append(properties,
				property{Name: "cdx:darwin:codesign:teamIdentifier", Value: value},
				property{Name: "cdx:darwin:codesign:signed", Value: fmt.Sprintf("%t", value != "not set")},
			)
		case strings.HasPrefix(line, "Runtime Version="):
			properties = append(properties, property{Name: "cdx:darwin:codesign:runtimeVersion", Value: strings.TrimPrefix(line, "Runtime Version=")})
		case strings.HasPrefix(line, "Authority="):
			authorities = append(authorities, strings.TrimPrefix(line, "Authority="))
		}
	}
	if len(authorities) > 0 {
		properties = append(properties,
			property{Name: "cdx:darwin:codesign:authorityCount", Value: fmt.Sprintf("%d", len(authorities))},
		)
		for _, authority := range uniqueSortedStrings(authorities) {
			properties = append(properties, property{Name: "cdx:darwin:codesign:authority", Value: authority})
		}
	}
	return uniqueProperties(properties)
}

func runSpctlInspection(path string) []property {
	stdout, stderr, _ := commandRunner("spctl", "--assess", "--type", "execute", "--verbose=4", path)
	combined := strings.TrimSpace(strings.Join([]string{stdout, stderr}, "\n"))
	if combined == "" {
		return nil
	}
	return parseSpctlOutput(combined)
}

func parseSpctlOutput(output string) []property {
	var properties []property
	assessment := "unknown"
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasSuffix(line, ": accepted"):
			assessment = "accepted"
		case strings.HasSuffix(line, ": rejected"):
			assessment = "rejected"
		case strings.HasPrefix(line, "source="):
			properties = append(properties, property{Name: "cdx:darwin:notarization:source", Value: strings.TrimPrefix(line, "source=")})
		case strings.HasPrefix(line, "origin="):
			properties = append(properties, property{Name: "cdx:darwin:notarization:origin", Value: strings.TrimPrefix(line, "origin=")})
		}
	}
	properties = append(properties, property{Name: "cdx:darwin:notarization:assessment", Value: assessment})
	return uniqueProperties(properties)
}

func inspectDarwinHost() []hostFinding {
	stdout, stderr, err := runCommand("spctl", "--status")
	statusOutput := strings.TrimSpace(firstNonEmpty(stdout, stderr))
	if err != nil && statusOutput == "" {
		return nil
	}
	status := "unknown"
	if strings.Contains(strings.ToLower(statusOutput), "enabled") {
		status = "enabled"
	} else if strings.Contains(strings.ToLower(statusOutput), "disabled") {
		status = "disabled"
	}
	return []hostFinding{{
		Kind:        "darwin-gatekeeper-status",
		Name:        "gatekeeper-system-policy",
		Version:     status,
		Description: statusOutput,
		Properties:  []property{{Name: "cdx:darwin:gatekeeper:status", Value: status}},
	}}
}

func inspectWindowsPaths(paths []string) []pathInspection {
	results, err := windowsPowerShellJSONRunner(pathsInspectionPowerShellScript(), map[string]any{
		"paths": uniqueSortedStrings(paths),
	})
	if err != nil {
		return nil
	}
	var inspections []pathInspection
	for _, item := range results {
		pathValue, _ := item["path"].(string)
		if pathValue == "" {
			continue
		}
		inspections = append(inspections, pathInspection{Path: pathValue, Properties: mapToProperties(item, "path")})
	}
	return inspections
}

func inspectWindowsHost() []hostFinding {
	results, err := windowsPowerShellJSONRunner(wdacInspectionPowerShellScript(), nil)
	if err != nil {
		return nil
	}
	var findings []hostFinding
	for _, item := range results {
		kind, _ := item["kind"].(string)
		name, _ := item["name"].(string)
		version, _ := item["version"].(string)
		description, _ := item["description"].(string)
		pathValue, _ := item["path"].(string)
		sha256Value, _ := item["sha256"].(string)
		findings = append(findings, hostFinding{
			Kind:        kind,
			Name:        name,
			Version:     version,
			Description: description,
			Path:        pathValue,
			SHA256:      sha256Value,
			Properties:  mapToProperties(item, "kind", "name", "version", "description", "path", "sha256"),
		})
	}
	return findings
}

func pathsInspectionPowerShellScript() string {
	return `$payload = ConvertFrom-Json -InputObject $env:TRUSTINSPECTOR_PAYLOAD_JSON
$results = @()
foreach ($path in $payload.paths) {
  if (-not (Test-Path -LiteralPath $path)) { continue }
  try {
	$sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    $entry = [ordered]@{
      path = $path
      'cdx:windows:authenticode:status' = [string]$sig.Status
      'cdx:windows:authenticode:isOSBinary' = [string]$sig.IsOSBinary
    }
    if ($sig.StatusMessage) { $entry['cdx:windows:authenticode:statusMessage'] = [string]$sig.StatusMessage }
    if ($sig.SignerCertificate) {
      $entry['cdx:windows:authenticode:signerSubject'] = [string]$sig.SignerCertificate.Subject
      $entry['cdx:windows:authenticode:signerIssuer'] = [string]$sig.SignerCertificate.Issuer
      $entry['cdx:windows:authenticode:signerThumbprint'] = [string]$sig.SignerCertificate.Thumbprint
      $entry['cdx:windows:authenticode:signerNotAfter'] = [string]$sig.SignerCertificate.NotAfter.ToUniversalTime().ToString('o')
    }
    if ($sig.TimeStamperCertificate) {
      $entry['cdx:windows:authenticode:timestampSubject'] = [string]$sig.TimeStamperCertificate.Subject
      $entry['cdx:windows:authenticode:timestampIssuer'] = [string]$sig.TimeStamperCertificate.Issuer
      $entry['cdx:windows:authenticode:timestampThumbprint'] = [string]$sig.TimeStamperCertificate.Thumbprint
    }
    $results += [pscustomobject]$entry
  } catch {
	$results += [pscustomobject]@{
	  path = $path
	  'cdx:windows:authenticode:status' = 'error'
	  'cdx:windows:authenticode:error' = [string]$_.Exception.Message
	}
  }
}
$results | ConvertTo-Json -Depth 6 -Compress`
}

func wdacInspectionPowerShellScript() string {
	return `$results = @()
$policyRoot = Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active'
$policyFiles = @()
if (Test-Path -LiteralPath $policyRoot) {
  $policyFiles = Get-ChildItem -LiteralPath $policyRoot -File -ErrorAction SilentlyContinue
}
$results += [pscustomobject]@{
  kind = 'windows-wdac-status'
  name = 'wdac-active-policies'
  version = [string]$policyFiles.Count
  description = $policyRoot
  'cdx:windows:wdac:activePolicyCount' = [string]$policyFiles.Count
}
foreach ($file in $policyFiles) {
  $sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
  $results += [pscustomobject]@{
    kind = 'windows-wdac-policy'
    name = $file.BaseName
    path = $file.FullName
    version = [string]$file.Length
    description = $file.Name
    sha256 = $sha256
    'cdx:windows:wdac:policyPath' = $file.FullName
    'cdx:windows:wdac:policySize' = [string]$file.Length
    'cdx:windows:wdac:lastModified' = [string]$file.LastWriteTimeUtc.ToString('o')
  }
}
$results | ConvertTo-Json -Depth 6 -Compress`
}

func runWindowsPowerShellJSON(script string, payload map[string]any) ([]map[string]any, error) {
	payloadJSON := "{}"
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		payloadJSON = string(encoded)
	}
	stdout, stderr, err := runCommandWithEnv(map[string]string{"TRUSTINSPECTOR_PAYLOAD_JSON": payloadJSON}, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("powershell failed: %w: %s", err, strings.TrimSpace(stderr))
	}
	decoded := strings.TrimSpace(stdout)
	if decoded == "" || decoded == "null" {
		return nil, nil
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(decoded), &list); err == nil {
		return list, nil
	}
	var item map[string]any
	if err := json.Unmarshal([]byte(decoded), &item); err == nil {
		return []map[string]any{item}, nil
	}
	return nil, fmt.Errorf("unable to parse powershell JSON output: %s", decoded)
}

func runCommand(name string, args ...string) (string, string, error) {
	return runCommandWithEnv(nil, name, args...)
}

func runCommandWithEnv(extraEnv map[string]string, name string, args ...string) (string, string, error) {
	cmd := exec.Command(name, args...)
	if len(extraEnv) > 0 {
		env := os.Environ()
		for key, value := range extraEnv {
			env = append(env, key+"="+value)
		}
		cmd.Env = env
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
}

func mapToProperties(item map[string]any, excludeKeys ...string) []property {
	excluded := make(map[string]struct{}, len(excludeKeys))
	for _, key := range excludeKeys {
		excluded[key] = struct{}{}
	}
	var properties []property
	for key, value := range item {
		if _, ok := excluded[key]; ok {
			continue
		}
		stringValue := strings.TrimSpace(fmt.Sprintf("%v", value))
		if stringValue == "" || stringValue == "<nil>" || stringValue == "[]" {
			continue
		}
		properties = append(properties, property{Name: key, Value: stringValue})
	}
	return uniqueProperties(properties)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	uniqueValues := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		uniqueValues = append(uniqueValues, trimmed)
	}
	sort.Strings(uniqueValues)
	if len(uniqueValues) == 0 {
		return nil
	}
	return uniqueValues
}

func uniqueProperties(values []property) []property {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	uniqueValues := make([]property, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value.Name) == "" || strings.TrimSpace(value.Value) == "" {
			continue
		}
		key := value.Name + "\x00" + value.Value
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		uniqueValues = append(uniqueValues, value)
	}
	sort.Slice(uniqueValues, func(i, j int) bool {
		if uniqueValues[i].Name == uniqueValues[j].Name {
			return uniqueValues[i].Value < uniqueValues[j].Value
		}
		return uniqueValues[i].Name < uniqueValues[j].Name
	})
	if len(uniqueValues) == 0 {
		return nil
	}
	return uniqueValues
}
