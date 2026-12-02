package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests for the second review of the trustinspector readers (cdxgen issue
// 4929): bounded work on hostile input, the walk never refusing what
// crypto/x509 parses, PKCS#12 key-derivation details and the host and merge
// paths.

// baseCertificate is a valid ECDSA certificate with a dNSName; the tests bend
// copies of its parts.
func baseCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "round2"},
		NotBefore:    time.Unix(1700000000, 0),
		NotAfter:     time.Unix(1900000000, 0),
		DNSNames:     []string{"a.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// splitCertificate returns the TBSCertificate children, the signature
// algorithm and the signature of a certificate as stored.
func splitCertificate(t *testing.T, der []byte) (tbsChildren [][]byte, sigAlg, sig []byte) {
	t.Helper()
	outer, _, err := readTLV(der)
	if err != nil {
		t.Fatal(err)
	}
	parts, _ := outer.children()
	tbs, _ := parts[0].children()
	for _, child := range tbs {
		tbsChildren = append(tbsChildren, child.full)
	}
	return tbsChildren, parts[1].full, parts[2].full
}

func assembleCertificate(tbs [][]byte, sigAlg, sig []byte, extraOuter ...[]byte) []byte {
	parts := [][]byte{encodeDERElement(0x30, tbs...), sigAlg, sig}
	parts = append(parts, extraOuter...)
	return encodeDERElement(0x30, parts...)
}

func baseCertificateParts(t *testing.T) (tbs [][]byte, sigAlg, sig []byte) {
	t.Helper()
	return splitCertificate(t, baseCertificate(t))
}

func oidBytes(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// pbkdf2AlgorithmIdentifier wraps PBKDF2-params as an AlgorithmIdentifier.
func pbkdf2AlgorithmIdentifier(parameters []byte) pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: parameters}}
}

// legacyPBEAlgorithm is a PKCS#12 PBE AlgorithmIdentifier (RFC 7292 appendix
// C) with the given iteration count.
func legacyPBEAlgorithm(oid asn1.ObjectIdentifier, iterations int) pkix.AlgorithmIdentifier {
	parameters, _ := asn1.Marshal(struct {
		Salt       []byte
		Iterations int
	}{[]byte("saltsalt"), iterations})
	return pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: parameters}}
}

// pbes2AES256Algorithm is a PBES2 AlgorithmIdentifier with PBKDF2 (the given
// PRF, "sha1" meaning the DER default, which is left out) and AES-256-CBC.
func pbes2AES256Algorithm(prf string, iterations int) pkix.AlgorithmIdentifier {
	type kdfParameters struct {
		Salt       []byte
		Iterations int
		PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	kdf := kdfParameters{Salt: []byte("saltsalt"), Iterations: iterations}
	if prf == "sha256" {
		kdf.PRF = pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue}
	}
	var kdfBytes []byte
	if prf == "sha1" {
		kdfBytes, _ = asn1.Marshal(struct {
			Salt       []byte
			Iterations int
		}{kdf.Salt, kdf.Iterations})
	} else {
		kdfBytes, _ = asn1.Marshal(kdf)
	}
	parameters, _ := asn1.Marshal(struct {
		KeyDerivation    pkix.AlgorithmIdentifier
		EncryptionScheme pkix.AlgorithmIdentifier
	}{
		pbkdf2AlgorithmIdentifier(kdfBytes),
		pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: encodeDERElement(0x04, make([]byte, 16))}},
	})
	return pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: parameters}}
}

func assertWithin(t *testing.T, limit time.Duration, name string, work func()) {
	t.Helper()
	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		work()
		done <- time.Since(start)
	}()
	select {
	case elapsed := <-done:
		if elapsed > limit {
			t.Fatalf("%s took %v, want under %v", name, elapsed, limit)
		}
	case <-time.After(limit * 10):
		t.Fatalf("%s did not finish within %v", name, limit*10)
	}
}

func TestDottedOIDBounds(t *testing.T) {
	cases := []struct {
		name    string
		content []byte
		want    string
		ok      bool
	}{
		{"rsaEncryption", []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}, "1.2.840.113549.1.1.1", true},
		{"empty", nil, "", false},
		{"truncated arc", []byte{0x2a, 0x81}, "", false},
		{"arc over uint64", append([]byte{0x2a}, append(bytes.Repeat([]byte{0xff}, 10), 0x7f)...), "1.2." + "151115727451828646838271", true},
		{"first arc over uint64", append(bytes.Repeat([]byte{0xff}, 10), 0x7f), "2." + "151115727451828646838191", true},
		{"64 bytes", append(bytes.Repeat([]byte{0x2a}, 63), 0x2a), "", true},
		{"65 bytes", bytes.Repeat([]byte{0x2a}, 65), "", false},
	}
	for _, tc := range cases {
		got, ok := dottedOID(tc.content)
		if ok != tc.ok || (tc.want != "" && got != tc.want) {
			t.Errorf("%s: got %q ok=%v, want %q ok=%v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHugeOIDIsLinear(t *testing.T) {
	tbs, _, sig := baseCertificateParts(t)
	oid := append(bytes.Repeat([]byte{0x81}, 4<<20), 0x01)
	cert := assembleCertificate(tbs, encodeDERElement(0x30, encodeDERElement(0x06, oid)), sig)
	assertWithin(t, time.Second, "4 MiB OID", func() {
		entry, _ := newCertEntry(cert, cert, false)
		material := entry.material("huge.der", 1)
		if len(material.SignatureAlgorithmOid) > 128 {
			t.Errorf("signatureAlgorithmOid is %d bytes long", len(material.SignatureAlgorithmOid))
		}
		if _, err := sniffTrustMaterial(cert, "huge.der"); err != nil {
			t.Errorf("sniff: %v", err)
		}
	})
}

func TestManyExtensionWrappersAreLinear(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	children := append([][]byte{}, tbs...)
	for i := 0; i < 99000; i++ {
		children = append(children, []byte{0xa3, 0x00})
	}
	cert := assembleCertificate(children, sigAlg, sig)
	goParses := func() bool { _, err := x509.ParseCertificate(cert); return err == nil }()
	// Natively this takes under 0.1 s and the quadratic walk took minutes; the
	// limit leaves room for emulated 32-bit runs.
	assertWithin(t, 4*time.Second, "99,000 [3] elements", func() {
		entry, _ := newCertEntry(cert, cert, false)
		if goParses && entry.cert == nil {
			t.Errorf("crypto/x509 parses the certificate, the entry is not parsed (issues %v)", entry.issues)
		}
		var file []byte
		for i := 0; i < 20; i++ {
			file = append(file, cert...)
		}
		parseDERCertificates(file)
	})
}

func TestFirstExtensionsElementWins(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	// A second [3] element holding garbage follows the real one. Go reads the
	// first; so must the walk.
	children := append([][]byte{}, tbs...)
	children = append(children, encodeDERElement(0xa3, []byte{0x05, 0x00}))
	cert := assembleCertificate(children, sigAlg, sig)
	walked, _, err := walkCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	if walked.extensionsIndex != len(tbs)-1 {
		t.Fatalf("extensionsIndex %d, want %d (the first [3])", walked.extensionsIndex, len(tbs)-1)
	}
	if !walked.extensionsOK || walked.extension(sanOID) == nil {
		t.Fatalf("the extensions of the first [3] were not read: ok=%v", walked.extensionsOK)
	}
}

// goParsedShapes returns certificates Go parses although they carry elements
// the walk once demanded to be absent, plus a valid OID over the walk's bound.
func goParsedShapes(t *testing.T) map[string][]byte {
	tbs, sigAlg, sig := baseCertificateParts(t)
	null := []byte{0x05, 0x00}
	shapes := map[string][]byte{}
	shapes["tbs-extra"] = assembleCertificate(append(append([][]byte{}, tbs...), null), sigAlg, sig)
	shapes["cert-extra"] = assembleCertificate(tbs, sigAlg, sig, null)

	validity := append([][]byte{}, tbs...)
	times, _ := mustChildren(t, tbs[4])
	validity[4] = encodeDERElement(0x30, times[0].full, times[1].full, times[1].full)
	shapes["validity-3"] = assembleCertificate(validity, sigAlg, sig)

	spkiTBS := append([][]byte{}, tbs...)
	spki, _ := mustChildren(t, tbs[6])
	spkiTBS[6] = encodeDERElement(0x30, spki[0].full, spki[1].full, null)
	shapes["spki-3"] = assembleCertificate(spkiTBS, sigAlg, sig)

	algParts, _ := mustChildren(t, sigAlg)
	threeAlg := encodeDERElement(0x30, algParts[0].full, null, null)
	algTBS := append([][]byte{}, tbs...)
	algTBS[2] = threeAlg
	shapes["algid-3"] = assembleCertificate(algTBS, threeAlg, sig)

	longOID := encodeDERElement(0x06, bytes.Repeat([]byte{0x2a}, 200))
	longAlg := encodeDERElement(0x30, longOID)
	longTBS := append([][]byte{}, tbs...)
	longTBS[2] = longAlg
	shapes["oid-over-bound"] = assembleCertificate(longTBS, longAlg, sig)
	return shapes
}

func mustChildren(t *testing.T, der []byte) ([]tlv, error) {
	t.Helper()
	element, _, err := readTLV(der)
	if err != nil {
		t.Fatal(err)
	}
	children, err := element.children()
	if err != nil {
		t.Fatal(err)
	}
	return children, nil
}

func entryState(entry certEntry) string {
	switch {
	case entry.unreadable:
		return "unreadable"
	case entry.cert != nil:
		return "parsed"
	}
	return "lenient"
}

// A certificate that crypto/x509 parses is never lenient or unreadable.
func TestGoParsedCertificatesStayParsed(t *testing.T) {
	inputs := goParsedShapes(t)
	files, err := filepath.Glob(filepath.Join(nonconformantDir, "single", "*.der"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no lab certificates: %v", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		inputs[filepath.Base(file)] = data
	}
	parsedByGo := 0
	for name, der := range inputs {
		if _, err := x509.ParseCertificate(der); err != nil {
			continue
		}
		parsedByGo++
		entry, _ := newCertEntry(der, der, false)
		if state := entryState(entry); state != "parsed" {
			t.Errorf("%s: crypto/x509 parses it, the entry is %s (issues %v)", name, state, entry.issues)
		}
		// The same through the sniffer, which every call site uses.
		sniffed, err := sniffTrustMaterial(der, name)
		if err != nil || len(sniffed.certificates) != 1 || entryState(sniffed.certificates[0]) != "parsed" {
			t.Errorf("%s: sniffed as %v, %v", name, sniffed, err)
		}
	}
	for _, shape := range []string{"tbs-extra", "cert-extra", "validity-3", "spki-3", "algid-3", "oid-over-bound"} {
		if _, err := x509.ParseCertificate(inputs[shape]); err != nil {
			t.Errorf("%s: this Go version no longer parses the shape (%v), replace it", shape, err)
		}
	}
	t.Logf("%d of %d inputs parse in crypto/x509", parsedByGo, len(inputs))
}

func TestPBKDF2DefaultPRF(t *testing.T) {
	salt := []byte("saltsalt")
	build := func(withKeyLength bool) []byte {
		body := append(encodeDERElement(0x04, salt), encodeDERElement(0x02, []byte{0x08, 0x00})...)
		if withKeyLength {
			body = append(body, encodeDERElement(0x02, []byte{0x20})...)
		}
		return encodeDERElement(0x30, body)
	}
	for _, withKeyLength := range []bool{false, true} {
		parameters := build(withKeyLength)
		kdf := pbkdf2AlgorithmIdentifier(parameters)
		got, ok := readPBKDF2(kdf)
		if !ok {
			t.Fatalf("keyLength=%v: PBKDF2 parameters without prf are refused", withKeyLength)
		}
		if got.prf().Size() != 20 {
			t.Errorf("keyLength=%v: default PRF has output size %d, want 20 (hmacWithSHA1)", withKeyLength, got.prf().Size())
		}
	}
}

func TestKeytoolDefaultPRFStoreIsRead(t *testing.T) {
	for _, name := range []string{"keytool-pbes2-hmacsha1.p12", "openssl-pbes2-aes256-sha1mac.p12"} {
		data, err := os.ReadFile(filepath.Join("testdata", "pkcs12-prf", name))
		if err != nil {
			t.Fatal(err)
		}
		sniffed, err := sniffTrustMaterial(data, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(sniffed.keystores) != 1 || !sniffed.keystores[0].complete || len(sniffed.keystores[0].certs) != 1 {
			t.Errorf("%s: want one complete store with one certificate, got %+v", name, sniffed.keystores)
		}
		if len(sniffed.notes) != 0 {
			t.Errorf("%s: unexpected notes %v", name, sniffed.notes)
		}
	}
}

// With keytool at hand, the store is written at test time, so a change in
// keytool's encoding shows here.
func TestKeytoolPBES2HmacSHA1StoreAtTestTime(t *testing.T) {
	keytool, err := exec.LookPath("keytool")
	if err != nil {
		t.Skip("keytool is not installed; keytool-pbes2-hmacsha1.p12 in testdata/pkcs12-prf covers the encoding")
	}
	store := filepath.Join(t.TempDir(), "store.p12")
	command := exec.Command(keytool, "-importcert", "-noprompt", "-alias", "a",
		"-file", filepath.Join(nonconformantDir, "single", "good-rsa.crt"), "-storetype", "PKCS12",
		"-keystore", store, "-storepass", "changeit",
		"-J-Dkeystore.pkcs12.certProtectionAlgorithm=PBEWithHmacSHA1AndAES_256")
	if output, err := command.CombinedOutput(); err != nil {
		t.Skipf("this keytool cannot write the store: %v: %s", err, output)
	}
	data, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	sniffed, err := sniffTrustMaterial(data, "store.p12")
	if err != nil || len(sniffed.keystores) != 1 || len(sniffed.keystores[0].certs) != 1 || !sniffed.keystores[0].complete {
		t.Fatalf("keytool store not listed: %+v, %v", sniffed, err)
	}
}

func TestLegacyPBEUsesTheSameLimit(t *testing.T) {
	saved, savedMax := pkcs12IterationBudget, maxPKCS12Iterations
	defer func() { pkcs12IterationBudget, maxPKCS12Iterations = saved, savedMax }()
	for _, iterations := range []int{100001, 150000, 200000} {
		pkcs12IterationBudget = 1 << 40
		if _, _, err := pkcs12PBECipher(legacyPBEAlgorithm(oidPBE3KeyTripleDES, iterations), pkcs12Passwords()[0]); err != nil {
			t.Errorf("%d iterations: %v, want accepted (limit %d)", iterations, err, maxPKCS12Iterations)
		}
	}
	pkcs12IterationBudget = 1 << 40
	if _, _, err := pkcs12PBECipher(legacyPBEAlgorithm(oidPBE3KeyTripleDES, 200001), pkcs12Passwords()[0]); err == nil {
		t.Error("200001 iterations accepted")
	}
}

func TestIterationBudgetChargesEveryBlock(t *testing.T) {
	saved := pkcs12IterationBudget
	defer func() { pkcs12IterationBudget = saved }()
	const iterations = 1000
	charged := func(work func() error) int64 {
		pkcs12IterationBudget = 1 << 40
		before := pkcs12IterationBudget
		if err := work(); err != nil {
			t.Fatal(err)
		}
		return before - pkcs12IterationBudget
	}
	password := pkcs12Passwords()[0]
	// The PKCS#12 KDF runs one SHA-1 chain per 20 output bytes: the key, then
	// the 8-byte IV.
	for _, tc := range []struct {
		name   string
		oid    asn1.ObjectIdentifier
		blocks int64
	}{
		{"3DES (24-byte key and IV)", oidPBE3KeyTripleDES, 3},
		{"2-key 3DES (16-byte key and IV)", oidPBE2KeyTripleDES, 2},
		{"RC2-128", oidPBERC2128, 2},
		{"RC2-40", oidPBERC240, 2},
	} {
		got := charged(func() error {
			_, _, err := pkcs12PBECipher(legacyPBEAlgorithm(tc.oid, iterations), password)
			return err
		})
		if got != tc.blocks*iterations {
			t.Errorf("%s: charged %d, want %d", tc.name, got, tc.blocks*iterations)
		}
	}
	// PBKDF2 for a 32-byte key: two blocks of SHA-1, one of SHA-256.
	for _, tc := range []struct {
		prf    string
		blocks int64
	}{{"sha1", 2}, {"sha256", 1}} {
		got := charged(func() error {
			_, _, err := pbes2Cipher(pbes2AES256Algorithm(tc.prf, iterations), password)
			return err
		})
		if got != tc.blocks*iterations {
			t.Errorf("PBES2 AES-256 with %s: charged %d, want %d", tc.prf, got, tc.blocks*iterations)
		}
	}
	// A budget that covers one block but not three refuses the 3DES store.
	pkcs12IterationBudget = 2 * iterations
	if _, _, err := pkcs12PBECipher(legacyPBEAlgorithm(oidPBE3KeyTripleDES, iterations), password); err == nil {
		t.Error("a 3-block derivation passed a budget for 2")
	}
}

// pfxWith wraps an authSafe body in a PFX that pkcs12Iterations recognizes.
func pfxWith(t *testing.T, authSafeContent []byte) []byte {
	t.Helper()
	octets := encodeDERElement(0x04, authSafeContent)
	contentInfo := encodeDERElement(0x30, oidBytes(t, oidPKCS7Data), encodeDERElement(0xa0, octets))
	return encodeDERElement(0x30, encodeDERElement(0x02, []byte{3}), contentInfo)
}

func TestPKCS12NotesNameTheirCause(t *testing.T) {
	dataSafe := encodeDERElement(0x30, oidBytes(t, oidPKCS7Data))
	var manySafes []byte
	for i := 0; i < maxPKCS12Safes+1; i++ {
		manySafes = append(manySafes, dataSafe...)
	}
	cases := []struct {
		name string
		pfx  []byte
		want string
	}{
		{"authSafe is not a sequence of safes", pfxWith(t, []byte{0x05, 0x00}), "could not be read"},
		{"more than 64 safes", pfxWith(t, encodeDERElement(0x30, manySafes)), "has more than 64 safes"},
	}
	for _, tc := range cases {
		sniffed, err := sniffTrustMaterial(tc.pfx, "x.p12")
		if err != nil || len(sniffed.keystores) != 1 || len(sniffed.notes) == 0 {
			t.Fatalf("%s: %+v, %v", tc.name, sniffed, err)
		}
		note := strings.Join(sniffed.notes, "; ")
		if !strings.Contains(note, tc.want) || strings.Contains(note, "no default password") {
			t.Errorf("%s: note %q, want it to say %q and not blame the password", tc.name, note, tc.want)
		}
	}
}

// unreadableKeychainPEM holds one certificate that is not readable (valid
// base64, not DER) between two good ones.
func unreadableKeychainPEM(t *testing.T) string {
	good, err := os.ReadFile(filepath.Join(nonconformantDir, "single", "good-rsa.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("this is not a certificate")})
	return string(good) + string(bad)
}

func TestMacOSHostKeepsUnreadableEntryWarnings(t *testing.T) {
	saved := commandRunner
	defer func() { commandRunner = saved }()
	text := unreadableKeychainPEM(t)
	commandRunner = func(name string, args ...string) (string, string, error) {
		if strings.HasSuffix(args[len(args)-1], "SystemRootCertificates.keychain") {
			return "", "", nil
		}
		return text, "", nil
	}
	materials, warnings := inspectDarwinHostTrustMaterials()
	var unreadable int
	for _, material := range materials {
		if material.Readable != nil && !*material.Readable {
			unreadable++
		}
	}
	if len(materials) != 2 || unreadable != 1 {
		t.Fatalf("want two materials with one unreadable, got %d with %d", len(materials), unreadable)
	}
	if !strings.Contains(strings.Join(warnings, "; "), "certificate 2 of /Library/Keychains/System.keychain could not be read") {
		t.Errorf("no warning for the unreadable block: %v", warnings)
	}
}

func TestMacOSHostWarnsAtThePEMBlockLimit(t *testing.T) {
	saved := commandRunner
	defer func() { commandRunner = saved }()
	good, _ := os.ReadFile(filepath.Join(nonconformantDir, "single", "good-rsa.crt"))
	text := strings.Repeat(string(good), pemScanLimit+5)
	commandRunner = func(name string, args ...string) (string, string, error) {
		if strings.HasSuffix(args[len(args)-1], "SystemRootCertificates.keychain") {
			return "", "", nil
		}
		return text, "", nil
	}
	_, warnings := inspectDarwinHostTrustMaterials()
	if !strings.Contains(strings.Join(warnings, "; "), "PEM block limit") {
		t.Errorf("no PEM block limit warning: %v", warnings)
	}
}

func TestWindowsHostListsUnreadableEntriesAndFlagsTrailingData(t *testing.T) {
	saved := windowsPowerShellJSONRunner
	defer func() { windowsPowerShellJSONRunner = saved }()
	good, err := os.ReadFile(filepath.Join(nonconformantDir, "single", "good-rsa.der"))
	if err != nil {
		t.Fatal(err)
	}
	trailing := append(append([]byte{}, good...), 0, 0, 0, 0)
	items := []map[string]any{
		{"store": "Root", "rawData": base64.StdEncoding.EncodeToString(trailing)},
		{"store": "Root", "rawData": base64.StdEncoding.EncodeToString([]byte("not a certificate"))},
	}
	windowsPowerShellJSONRunner = func(string, map[string]any) ([]map[string]any, error) { return items, nil }
	materials, warnings := inspectWindowsHostTrustMaterials()
	if len(materials) != 2 {
		t.Fatalf("want two materials, got %d (warnings %v)", len(materials), warnings)
	}
	var sawTrailing, sawUnreadable bool
	for _, material := range materials {
		if slicesContains(material.ParseIssues, issueTrailingData) {
			sawTrailing = true
		}
		if material.Readable != nil && !*material.Readable {
			sawUnreadable = true
		}
	}
	if !sawTrailing || !sawUnreadable {
		t.Errorf("trailing-data %v, unreadable material %v", sawTrailing, sawUnreadable)
	}
	if !strings.Contains(strings.Join(warnings, "; "), `certificate 2 of Cert:\LocalMachine\Root could not be read`) {
		t.Errorf("no warning for the unreadable entry: %v", warnings)
	}
}

func slicesContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// The same certificate in a DER file and in a PEM block with trailing bytes
// gets the same parseIssues whichever path sorts first.
func TestParseIssuesAreTheUnionOverOccurrences(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(nonconformantDir, "single", "good-rsa.der"))
	if err != nil {
		t.Fatal(err)
	}
	withTrailing := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: append(append([]byte{}, good...), 0, 0)})
	for _, order := range [][2]string{{"a.der", "b.crt"}, {"b.der", "a.crt"}} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, order[0]), good, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, order[1]), withTrailing, 0o644); err != nil {
			t.Fatal(err)
		}
		accumulator := newMaterialAccumulator()
		for _, name := range order {
			data, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range parseFileMaterials(data, name, "generic", &warningList{}) {
				accumulator.add(entry.material, entry.location)
			}
		}
		materials := accumulator.resolve()
		if len(materials) != 1 || strings.Join(materials[0].ParseIssues, ",") != issueTrailingData {
			t.Errorf("%v: got %d materials, parseIssues %v, want one with [trailing-data]", order, len(materials), materials[0].ParseIssues)
		}
	}
}

func TestLenientDNSNamesNeedAnAcceptedSAN(t *testing.T) {
	tbs, sigAlg, sig := baseCertificateParts(t)
	// A name with a high byte is not IA5; the strict parser refuses the
	// extension and no name from it is reported.
	nonASCII := []byte{0x30, 0x0c, 0x82, 0x0a, 'a', 0xc3, 0xa9, 'x', '.', 'e', 'x', 'a', 'm', 'p'}
	replaced := append([][]byte{}, tbs...)
	extensions := encodeDERElement(0xa3, encodeDERElement(0x30, encodeDERElement(0x30,
		oidBytes(t, asn1.ObjectIdentifier{2, 5, 29, 17}), encodeDERElement(0x04, nonASCII))))
	replaced[len(replaced)-1] = extensions
	cert := assembleCertificate(replaced, sigAlg, sig)
	entry, _ := newCertEntry(cert, cert, false)
	if entry.lenient == nil {
		t.Fatalf("expected a lenient entry, got %s (%v)", entryState(entry), entry.issues)
	}
	if !slicesContains(entry.issues, issueInvalidExtension+sanOID) {
		t.Fatalf("issues %v, want the SAN extension refused", entry.issues)
	}
	if names := entry.lenient.dnsNames(); len(names) != 0 {
		t.Errorf("dnsNames of a refused SAN: %q", names)
	}
	// The check asks the strict parser, so it holds even when the
	// classifier reported another refusal first: a certificate with a
	// mismatched signature algorithm and a non-IA5 SAN lists no names.
	mismatched := append([][]byte{}, tbs...)
	mismatched[len(mismatched)-1] = extensions
	otherAlg := encodeDERElement(0x30, oidBytes(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}), []byte{0x05, 0x00})
	both := assembleCertificate(mismatched, otherAlg, sig)
	entry, _ = newCertEntry(both, both, false)
	if entry.lenient == nil || slicesContains(entry.issues, issueInvalidExtension+sanOID) {
		t.Fatalf("want the signature mismatch reported first, got %v", entry.issues)
	}
	if names := entry.lenient.dnsNames(); len(names) != 0 {
		t.Errorf("dnsNames with a non-IA5 SAN behind another refusal: %q", names)
	}
}

// lenientSANFixtures describes the certificates of testdata/lenient-san. Each
// is refused by crypto/x509; the names say whether a lenient reader may list
// its dNSNames. cdxgen carries the same bytes (test/data/cbom-nonconformant/
// lenient-san) and checks the same table, so both readers agree.
var lenientSANFixtures = []struct {
	name   string
	issues string
	dns    string
}{
	{"san-ok-signature-mismatch", "signature-algorithm-mismatch", "a.example,b.example"},
	{"san-non-ascii", "invalid-extension:2.5.29.17", ""},
	{"san-non-ascii-behind-mismatch", "signature-algorithm-mismatch", ""},
	{"san-bad-email-with-dns", "invalid-extension:2.5.29.17", ""},
}

func extensionElement(t *testing.T, value []byte) []byte {
	return encodeDERElement(0x30, oidBytes(t, asn1.ObjectIdentifier{2, 5, 29, 17}), encodeDERElement(0x04, value))
}

func san(items ...[]byte) []byte { return encodeDERElement(0x30, items...) }

func dnsName(value string) []byte { return encodeDERElement(0x82, []byte(value)) }

// TestWriteLenientSANFixtures regenerates testdata/lenient-san when
// TRUSTINSPECTOR_WRITE_FIXTURES names a directory; the files are copied to
// cdxgen's test data, they are not edited by hand.
func TestWriteLenientSANFixtures(t *testing.T) {
	dir := os.Getenv("TRUSTINSPECTOR_WRITE_FIXTURES")
	if dir == "" {
		t.Skip("set TRUSTINSPECTOR_WRITE_FIXTURES to a directory to regenerate the lenient-san fixtures")
	}
	tbs, sigAlg, sig := baseCertificateParts(t)
	otherAlg := encodeDERElement(0x30, oidBytes(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}), []byte{0x05, 0x00})
	build := func(value []byte, outer []byte) []byte {
		children := append([][]byte{}, tbs...)
		children[len(children)-1] = encodeDERElement(0xa3, encodeDERElement(0x30, extensionElement(t, value)))
		return assembleCertificate(children, outer, sig)
	}
	files := map[string][]byte{
		"san-ok-signature-mismatch":     build(san(dnsName("a.example"), dnsName("b.example")), otherAlg),
		"san-non-ascii":                 build(san(dnsName("a\xc3\xa9x.example")), sigAlg),
		"san-non-ascii-behind-mismatch": build(san(dnsName("a\xc3\xa9x.example")), otherAlg),
		"san-bad-email-with-dns":        build(san(dnsName("a.example"), encodeDERElement(0x81, []byte("\xc3\xa9@x.example"))), sigAlg),
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, der := range files {
		if err := os.WriteFile(filepath.Join(dir, name+".der"), der, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLenientSANFixtures(t *testing.T) {
	for _, fixture := range lenientSANFixtures {
		der, err := os.ReadFile(filepath.Join("testdata", "lenient-san", fixture.name+".der"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParseCertificate(der); err == nil {
			t.Fatalf("%s: crypto/x509 parses it", fixture.name)
		}
		entry, _ := newCertEntry(der, der, false)
		if entry.lenient == nil {
			t.Fatalf("%s: state %s", fixture.name, entryState(entry))
		}
		material := entry.material(fixture.name+".der", 1)
		if got := strings.Join(material.ParseIssues, ","); got != fixture.issues {
			t.Errorf("%s: parseIssues %q, want %q", fixture.name, got, fixture.issues)
		}
		if got := strings.Join(material.DNSNames, ","); got != fixture.dns {
			t.Errorf("%s: dnsNames %q, want %q", fixture.name, got, fixture.dns)
		}
	}
}
