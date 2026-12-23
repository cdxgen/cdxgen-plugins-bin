package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
)

type keyCase struct {
	name string
	// data is the file; secrets are the private values it holds.
	data    []byte
	secrets [][]byte
	// want: format, keyName, curve; public says the SPKI hash is expected.
	format, keyName, curve string
	public                 []byte
	encrypted              *bool
}

func pemOf(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

func sshString(values ...[]byte) []byte {
	var out []byte
	for _, value := range values {
		out = binary.BigEndian.AppendUint32(out, uint32(len(value)))
		out = append(out, value...)
	}
	return out
}

func mpint(n *big.Int) []byte {
	value := n.Bytes()
	if len(value) > 0 && value[0]&0x80 != 0 {
		value = append([]byte{0}, value...)
	}
	return value
}

// openSSHContainer frames a public key blob and a private section as
// PROTOCOL.key does.
func openSSHContainer(cipher, kdf string, public, private []byte) []byte {
	out := append([]byte(openSSHMagic), sshString([]byte(cipher), []byte(kdf), nil)...)
	out = binary.BigEndian.AppendUint32(out, 1)
	return append(out, sshString(public, private)...)
}

func marshalPKIX(t *testing.T, public crypto.PublicKey) []byte {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return spki
}

func keyCases(t *testing.T) []keyCase {
	t.Helper()
	must := func(data []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPublic, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecScalar := must(ecKey.Bytes())
	ecPoint := must(ecKey.PublicKey.Bytes())
	rsaSecrets := [][]byte{rsaKey.D.Bytes(), rsaKey.Primes[0].Bytes(), rsaKey.Primes[1].Bytes()}
	rsaSPKI, ecSPKI, edSPKI := marshalPKIX(t, &rsaKey.PublicKey), marshalPKIX(t, &ecKey.PublicKey), marshalPKIX(t, edPublic)

	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaKey)
	rsaPKCS8 := must(x509.MarshalPKCS8PrivateKey(rsaKey))
	sec1 := must(x509.MarshalECPrivateKey(ecKey))
	ecPKCS8 := must(x509.MarshalPKCS8PrivateKey(ecKey))
	edPKCS8 := must(x509.MarshalPKCS8PrivateKey(edKey))

	// DSA in the OpenSSL traditional form: version, p, q, g, y, x.
	integer := func(n *big.Int) []byte { return encodeDERElement(0x02, mpint(n)) }
	number := func(bits int) *big.Int {
		buffer := make([]byte, bits/8)
		if _, err := rand.Read(buffer); err != nil {
			t.Fatal(err)
		}
		buffer[0] |= 0x80
		return new(big.Int).SetBytes(buffer)
	}
	p, q, g, y, x := number(2048), number(256), number(2048), number(2048), number(256)
	dsa := encodeDERElement(0x30, integer(big.NewInt(0)), integer(p), integer(q), integer(g), integer(y), integer(x))
	dsaParameters := encodeDERElement(0x30, integer(p), integer(q), integer(g))
	dsaSPKI := encodeDERElement(0x30, algorithmElement(oidDSA, dsaParameters), encodeDERElement(0x03, []byte{0}, integer(y)))
	dsaPKCS8 := encodeDERElement(0x30, integer(big.NewInt(0)), algorithmElement(oidDSA, dsaParameters), encodeDERElement(0x04, integer(x)))

	// Encrypted PKCS#8: PBES2, PBKDF2 with hmacWithSHA256, AES-256-CBC. The
	// "ciphertext" stands for the secret.
	ciphertext := number(1024).Bytes()
	pbkdf2 := algorithmElement(oidPBKDF2Dotted, encodeDERElement(0x30, encodeDERElement(0x04, []byte("saltsalt")), integer(big.NewInt(600000)), algorithmElement("1.2.840.113549.2.9", []byte{5, 0})))
	aes := algorithmElement("2.16.840.1.101.3.4.1.42", encodeDERElement(0x04, make([]byte, 16)))
	encrypted := encodeDERElement(0x30, algorithmElement(oidPBES2Dotted, encodeDERElement(0x30, pbkdf2, aes)), encodeDERElement(0x04, ciphertext))

	sshRSA := openSSHContainer("none", "none",
		sshString([]byte("ssh-rsa"), mpint(big.NewInt(int64(rsaKey.E))), mpint(rsaKey.N)),
		sshString(mpint(rsaKey.D), mpint(rsaKey.Primes[0])))
	sshEC := openSSHContainer("aes256-ctr", "bcrypt",
		sshString([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), ecPoint), ecScalar)
	sshEd := openSSHContainer("none", "none", sshString([]byte("ssh-ed25519"), edPublic), sshString(edKey.Seed()))

	yes, no := true, false
	cases := []keyCase{
		{name: "pkcs1.der", data: pkcs1, secrets: rsaSecrets, format: "RSA", keyName: "RSA-2048", public: rsaSPKI},
		{name: "rsa8.der", data: rsaPKCS8, secrets: rsaSecrets, format: "PKCS8", keyName: "RSA-2048", public: rsaSPKI},
		{name: "sec1.der", data: sec1, secrets: [][]byte{ecScalar}, format: "EC", keyName: "ECDSA-P256", curve: "P-256", public: ecSPKI},
		{name: "ec8.der", data: ecPKCS8, secrets: [][]byte{ecScalar}, format: "PKCS8", keyName: "ECDSA-P256", curve: "P-256", public: ecSPKI},
		{name: "ed8.der", data: edPKCS8, secrets: [][]byte{edKey.Seed()}, format: "PKCS8", keyName: "Ed25519", curve: "Ed25519"},
		{name: "dsa.der", data: dsa, secrets: [][]byte{x.Bytes()}, format: "DSA", keyName: "DSA-2048", public: dsaSPKI},
		{name: "dsa8.der", data: dsaPKCS8, secrets: [][]byte{x.Bytes()}, format: "PKCS8", keyName: "DSA-2048"},
		{name: "enc.der", data: encrypted, secrets: [][]byte{ciphertext}, format: "ENCRYPTED-PKCS8", encrypted: &yes},
		{name: "openssh.bin", data: sshEd, secrets: [][]byte{edKey.Seed()}, format: "OPENSSH", keyName: "Ed25519", curve: "Ed25519", public: edSPKI, encrypted: &no},
	}
	for _, c := range []struct {
		from, label string
	}{
		{"pkcs1.der", "RSA PRIVATE KEY"}, {"rsa8.der", "PRIVATE KEY"}, {"sec1.der", "EC PRIVATE KEY"},
		{"ec8.der", "PRIVATE KEY"}, {"ed8.der", "PRIVATE KEY"}, {"dsa.der", "DSA PRIVATE KEY"},
		{"dsa8.der", "PRIVATE KEY"}, {"enc.der", "ENCRYPTED PRIVATE KEY"}, {"openssh.bin", "OPENSSH PRIVATE KEY"},
	} {
		index := slices.IndexFunc(cases, func(k keyCase) bool { return k.name == c.from })
		pemCase := cases[index]
		pemCase.name, pemCase.data = c.from+".pem", pemOf(c.label, pemCase.data)
		cases = append(cases, pemCase)
	}
	return append(cases,
		keyCase{name: "ssh-rsa.pem", data: pemOf("OPENSSH PRIVATE KEY", sshRSA), secrets: rsaSecrets, format: "OPENSSH", keyName: "RSA-2048", public: rsaSPKI, encrypted: &no},
		keyCase{name: "ssh-ec.pem", data: pemOf("OPENSSH PRIVATE KEY", sshEC), secrets: [][]byte{ecScalar}, format: "OPENSSH", keyName: "ECDSA-P256", curve: "P-256", public: ecSPKI, encrypted: &yes},
		keyCase{name: "legacy.pem", data: []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n" + base64.StdEncoding.EncodeToString(ciphertext) + "\n-----END RSA PRIVATE KEY-----\n"), secrets: [][]byte{ciphertext}, format: "ENCRYPTED-RSA", encrypted: &yes},
		// A cut body names the format only.
		keyCase{name: "cut.pem", data: pemOf("PRIVATE KEY", rsaPKCS8[:len(rsaPKCS8)/2]), secrets: rsaSecrets[:1], format: "PKCS8"},
	)
}

// assertNoSecret searches output for a private value raw, in hex and in base64
// at each of the three alignments, whole and in pieces.
func assertNoSecret(t *testing.T, name, output string, secret []byte) {
	t.Helper()
	const piece = 12
	for offset := 0; offset+piece <= len(secret); offset += 4 {
		window := secret[offset : offset+piece]
		forms := []string{string(window), hex.EncodeToString(window), strings.ToUpper(hex.EncodeToString(window))}
		for shift := range 3 {
			trimmed := window[shift:]
			trimmed = trimmed[:len(trimmed)/3*3]
			forms = append(forms, base64.StdEncoding.EncodeToString(trimmed), base64.RawURLEncoding.EncodeToString(trimmed))
		}
		for _, form := range forms {
			if strings.Contains(output, form) {
				t.Fatalf("%s: private value in the output", name)
			}
		}
	}
}

func TestPrivateKeyFacts(t *testing.T) {
	root := t.TempDir()
	cases := keyCases(t)
	for _, c := range cases {
		// The swept names: every case has a key name or a key head.
		writeFileRel(t, root, "srv/keys/"+c.name+".key", c.data)
	}
	materials, warnings := scanAll(t, root, scanOptions{})
	var buffer bytes.Buffer
	if err := writeJSONTo(&buffer, output{Materials: materials, Warnings: warnings}); err != nil {
		t.Fatal(err)
	}
	byPath := map[string]trustMaterial{}
	for _, material := range materials {
		byPath[material.Path] = material
	}
	for _, c := range cases {
		material, ok := byPath["/srv/keys/"+c.name+".key"]
		if !ok || material.Kind != "private-key" {
			t.Errorf("%s: not reported as a private key", c.name)
			continue
		}
		if material.Format != c.format || material.KeyName != c.keyName || material.Curve != c.curve {
			t.Errorf("%s: %s/%s/%s, want %s/%s/%s", c.name, material.Format, material.KeyName, material.Curve, c.format, c.keyName, c.curve)
		}
		wantSPKI := ""
		if c.public != nil {
			wantSPKI = sha256SumHex(c.public)
		}
		if material.SPKISHA256 != wantSPKI {
			t.Errorf("%s: spkiSha256 %q, want %q", c.name, material.SPKISHA256, wantSPKI)
		}
		if (c.encrypted == nil) != (material.KeyEncrypted == nil) || (c.encrypted != nil && *c.encrypted != *material.KeyEncrypted) {
			t.Errorf("%s: keyEncrypted %v", c.name, material.KeyEncrypted)
		}
		if strings.HasPrefix(c.name, "enc.der") {
			if material.KeyAlgorithmOid != "" || material.EncryptionAlgorithmOid != oidPBES2Dotted || material.KDF != "PBKDF2" ||
				material.PRF != "hmacWithSHA256" || material.Cipher != "aes-256-cbc" || material.KDFIterations != 600000 {
				t.Errorf("%s: %+v", c.name, material)
			}
		}
		for _, secret := range c.secrets {
			assertNoSecret(t, c.name, buffer.String(), secret)
		}
	}
}

// The parsed buffers that held a key are cleared.
func TestPrivateKeyBuffersAreCleared(t *testing.T) {
	for _, c := range keyCases(t) {
		data := slices.Clone(c.data)
		parseFileMaterials(data, "/k", "generic", &warningList{})
		for _, secret := range c.secrets {
			if bytes.Contains(data, secret) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(secret[:12]))) {
				t.Errorf("%s: the key is still in the buffer", c.name)
			}
		}
		if len(data) > 100 && !bytes.Equal(data[40:100], make([]byte, 60)) {
			t.Errorf("%s: the key is still in the buffer", c.name)
		}
	}
}

// A key and the certificate built on it name the same public key.
func TestPrivateKeySPKIMatchesCertificate(t *testing.T) {
	root := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFileRel(t, root, "srv/both.pem", append(pemOf("CERTIFICATE", der), pemOf("EC PRIVATE KEY", keyDER)...))
	materials, _ := scanAll(t, root, scanOptions{})
	if len(materials) != 2 || materials[0].SPKISHA256 == "" || materials[0].SPKISHA256 != materials[1].SPKISHA256 ||
		materials[1].KeyName != "ECDSA-P384" || materials[1].Curve != "P-384" {
		t.Fatalf("materials %+v", materials)
	}
}

func TestMalformedPrivateKeys(t *testing.T) {
	for _, c := range keyCases(t) {
		for length := 0; length < len(c.data); length += 7 {
			parseFileMaterials(slices.Clone(c.data[:length]), "/k", "generic", &warningList{})
			damaged := slices.Clone(c.data)
			damaged[length] ^= 0xff
			parseFileMaterials(damaged, "/k", "generic", &warningList{})
		}
	}
}
