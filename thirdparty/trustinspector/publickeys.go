package main

import (
	"bytes"
	"encoding/base64"
	"path"
	"strings"
)

// Readers for the public keys of package managers that are not OpenPGP
// keyrings as such: the SubjectPublicKeyInfo PEM files of apk-tools, the
// property lists of xbps, and the OpenPGP keys apt reads from a Signed-By
// field. They run on files of the repository-keyring locations only.

// packageKey is one SubjectPublicKeyInfo key.
type packageKey struct {
	spki []byte
	// signer is who the file says signs with the key, when it says so.
	signer string
}

// parsePackageKeys reads the SubjectPublicKeyInfo keys of a file: its PEM
// "PUBLIC KEY" blocks, or the one key of an xbps property list. limited
// reports that the PEM block limit stopped the scan.
func parsePackageKeys(data []byte) (keys []packageKey, limited bool) {
	if pem, signer, ok := xbpsPublicKey(data); ok {
		keys, limited = parsePackageKeys(pem)
		for index := range keys {
			keys[index].signer = signer
		}
		return keys, limited
	}
	limited = eachPEMBlock(data, func(block pemBlock) {
		if block.typ != "PUBLIC KEY" {
			return
		}
		if spki, ok := strictPEMBody(block.text); ok && parseSPKI(spki).oid != "" {
			keys = append(keys, packageKey{spki: spki})
		}
	})
	return keys, limited
}

// material builds the report material of a key. The location fields are
// added by the accumulator.
func (k packageKey) material(relPath string) *trustMaterial {
	info := parseSPKI(k.spki)
	digest := sha256SumBytes(k.spki)
	material := &trustMaterial{
		Kind:              "public-key",
		Name:              path.Base(relPath),
		Format:            "SPKI",
		Algorithm:         info.algorithm,
		KeyStrength:       info.bits,
		SPKISHA256:        sha256SumHex(k.spki),
		SPKISHA256Base64:  base64.StdEncoding.EncodeToString(digest),
		KeyName:           info.name,
		KeyBits:           info.bits,
		KeyAlgorithmOid:   info.oid,
		KeyParameterSet:   info.parameterSet,
		RSAPublicExponent: info.rsaPublicExponent(),
	}
	if k.signer != "" {
		material.UserIDs = []string{k.signer}
	}
	return material
}

// xbpsPublicKey returns the PEM text and the signer of an xbps public key
// file (lib/pubkey2fp.c and lib/repo.c in xbps): a property list whose
// dictionary holds the PEM file, in base64, under "public-key" and the signer
// under "signature-by". Only these two entries are looked for, so the file is
// not read as XML.
func xbpsPublicKey(data []byte) (pem []byte, signer string, ok bool) {
	if !bytes.Contains(data[:min(len(data), keyMaterialHeadBytes)], []byte("<plist")) {
		return nil, "", false
	}
	encoded, found := plistValue(data, "public-key", "data")
	if !found {
		return nil, "", false
	}
	pem, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(encoded)), ""))
	// The decoded text must not be a property list again.
	if err != nil || !startsWithPEMHeader(pem) || bytes.Contains(pem, []byte("<plist")) {
		return nil, "", false
	}
	if value, found := plistValue(data, "signature-by", "string"); found && len(value) <= 256 {
		signer = strings.TrimSpace(plistEntities.Replace(string(value)))
	}
	return pem, signer, true
}

var plistEntities = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")

// plistValue returns the text of the element that follows a key of a property
// list, when that element is of the given type.
func plistValue(data []byte, key, element string) ([]byte, bool) {
	_, rest, found := bytes.Cut(data, []byte("<key>"+key+"</key>"))
	if !found {
		return nil, false
	}
	rest, found = bytes.CutPrefix(bytes.TrimLeft(rest, " \t\r\n"), []byte("<"+element+">"))
	if !found {
		return nil, false
	}
	value, _, found := bytes.Cut(rest, []byte("</"+element+">"))
	return value, found
}

// holdsPackageKeyText reports whether the first bytes of a file carry one of
// the text forms a repository key comes in, which may follow a comment.
func holdsPackageKeyText(head []byte) bool {
	for _, marker := range []string{"-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----BEGIN PUBLIC KEY-----", "<key>public-key</key>"} {
		if bytes.Contains(head, []byte(marker)) {
			return true
		}
	}
	return false
}

// signedByKeys returns the text of the Signed-By fields of a deb822 sources
// file (sources.list(5)), where a key block can stand in place of a key file
// name: every line of it is indented, and a line with only a dot is an empty
// line.
func signedByKeys(data []byte) []byte {
	var text bytes.Buffer
	signedBy := false
	for line := range bytes.Lines(data) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 || line[0] == '#' {
			signedBy = signedBy && len(line) > 0
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, value, _ := bytes.Cut(line, []byte(":"))
			if signedBy = strings.EqualFold(string(bytes.TrimSpace(name)), "Signed-By"); signedBy {
				text.Write(bytes.TrimSpace(value))
				text.WriteByte('\n')
			}
			continue
		}
		if !signedBy {
			continue
		}
		if line = bytes.TrimSpace(line); !bytes.Equal(line, []byte(".")) {
			text.Write(line)
		}
		text.WriteByte('\n')
	}
	return text.Bytes()
}
