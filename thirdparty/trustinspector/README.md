# cdxgen trustinspector Helper

This directory contains the cdxgen-specific trust inspection helper used to build the `trustinspector-cdxgen-*` binaries. It is a custom tool maintained by the cdxgen team for trust-oriented OS and root filesystem inspection.

## What It Does

The helper provides lightweight JSON output for trust-oriented OS and rootfs inspection workflows. It is intentionally cdxgen-oriented and emits stable, merge-friendly JSON rather than full CycloneDX documents. The output is designed to be consumed by cdxgen's SBOM enrichment pipeline.

### Capabilities

- **Deep inspection of trusted keyring material and certificate stores** in unpacked root filesystems
- **macOS code-signing and notarization metadata** for selected application or binary paths
- **Windows Authenticode metadata** for selected executable paths
- **Windows WDAC active-policy inventory**
- **macOS Gatekeeper posture fallback** when direct host inspection is requested

### Trust Material Types

The tool inspects two categories of trust material:

1. **Public keys** - keyring files, signing keys, and certificate authority trust stores
2. **Certificates** - X.509 certificates, including CA certificates, intermediate certificates, and leaf certificates

## Command Modes

### rootfs

```bash
trustinspector-cdxgen rootfs [--extra-dir <rel>] [--embedded] <dir>
```

Inspect trust material inside an unpacked root filesystem. The directories of
the coverage table are read first, relative to the root, with a sourceType
each. Then the whole tree is swept for what lies anywhere else.

| sourceType        | Locations (relative to the root)                                                                                                                                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ca-store`        | `etc/ssl/certs`, `etc/ssl/cert.pem`, `etc/pki/tls/certs`, `etc/pki/ca-trust/extracted`, `etc/ca-certificates/extracted`, `var/lib/ca-certificates`, `usr/share/ca-certificates`, `usr/local/share/ca-certificates`, and the p11-kit trust sources below |
| `ca-blocklist`    | the `blocklist` and `blacklist` directories of the p11-kit trust sources, and any certificate a file marks as distrusted |
| `ca-deselected`   | entries prefixed `!` in `etc/ca-certificates.conf`, resolved under `usr/share/ca-certificates`, and a certificate that a CA store lists without trusting it |
| `repository-keyring` | the package manager keys listed under "Package manager keys" |
| `java-truststore` | `cacerts`, `jssecacerts`, `*.jks`, `*.jceks`, `*.truststore`, `*.p12`/`*.pfx` files under JVM and application roots, detected by content                                                                                              |
| `language-bundle` | `cacert.pem` bundles under `usr/lib`, `usr/local/lib`, `opt` (certifi, botocore, pip, ruby)                                                                                                                                           |
| `server-config`   | `etc/nginx`, `etc/apache2`, `etc/httpd`, `etc/haproxy`, `etc/letsencrypt`, `etc/kubernetes/pki`, `var/lib/kubelet/pki`, `etc/docker/certs.d`, `etc/containerd/certs.d`, `etc/envoy`, `etc/traefik`                                    |
| `generic`         | `--extra-dir <rel>` (repeatable; `..` and absolute paths are rejected)                                                                                                                                                                |

A file inside two table directories (Debian's `etc/ssl/certs/java/cacerts`)
takes the more specific one's `sourceType`. The table walks leave
`etc/ssl/private` and `etc/pki/tls/private` (relative to the scanned root) to
the sweep.

**Trust domains.** `trustDomain` names what a location is trusted for:
`ca-store` for the CA store locations, the package manager (`apt`, `rpm`,
`apk`, `pacman`, `xbps`, `portage`) for its keys, and `ca-distrusted` for a
certificate the system distrusts. Everything else is `generic`, and a
certificate with the sourceType `ca-deselected` is `generic` too.

**p11-kit trust sources.** These are `etc/pki/ca-trust/source` and
`usr/share/pki/ca-trust-source` (Fedora family), `etc/pki/trust` and
`usr/share/pki/trust` (SUSE), and `etc/ca-certificates/trust-source` and
`usr/share/ca-certificates/trust-source` (Arch). Their `*.p11-kit` files hold
certificates with trust attributes, and the labels follow the rules of the
p11-kit trust module. A certificate in a blocklist directory, or with
`x-distrusted: true` in any directory, is distrusted. Any other certificate in
an `anchors` directory is trusted. Directly in the source, a certificate is
trusted only with `trusted: true`, so one without the attribute, and one in a
plain PEM file, is `ca-deselected`. The purposes that a file attaches to a key
become `trustAcceptedPurposes` and `trustRejectedPurposes`.

#### Package manager keys

| trustDomain | Locations (relative to the root) |
| ----------- | -------------------------------- |
| `apt`       | `etc/apt/trusted.gpg`, `etc/apt/trusted.gpg.d`, `etc/apt/keyrings`, `usr/share/keyrings`, and the key blocks in `Signed-By` fields of `etc/apt/sources.list.d/*.sources` |
| `rpm`       | `etc/pki/rpm-gpg`, `usr/share/pki/rpm-gpg`, `usr/share/distribution-gpg-keys`, `usr/lib/rpm/gnupg/keys` and `usr/lib/rpm/pqkeys` (SUSE), `usr/lib/alt-gpgkeys` (ALT) |
| `apk`       | `etc/apk/keys`, `usr/share/apk/keys`, `usr/lib/apk/keys` |
| `pacman`    | `usr/share/pacman/keyrings`, `etc/pacman.d/gnupg/pubring.gpg` |
| `xbps`      | `var/db/xbps/keys` |
| `portage`   | `usr/share/openpgp-keys/gentoo-release.asc` |

A file of any name in these directories is read when its first 4 KiB hold a
key. OpenPGP keys are read in the binary and the armoured form. The apk keys
are PEM `PUBLIC KEY` blocks, and an xbps key is such a block in base64 inside a
property list. Keys of these two kinds have no OpenPGP fingerprint: they carry
`format: "SPKI"`, `spkiSha256`, `keyName` and `keyBits`, and the signer an xbps
file names is in `userIds`.

#### The sweep

The sweep walks the whole root once and reads every regular file the table did
not. It makes the same choice of files as cdxgen's own reader
(`lib/inventory/rootfsCerts.js`), so both list the same certificates,
keystores and private keys:

- A file named `cacerts` or `jssecacerts`, or ending in `.pem`, `.crt`,
  `.cer`, `.cert`, `.der`, `.p7b`, `.p7c`, `.p12`, `.pfx`, `.jks`, `.jceks`,
  `.truststore`, `.key` or `.p11-kit`, in any letter case, is read in full. A table row
  that reads only some names (`language-bundle`, `java-truststore`) leaves the
  others to the sweep.
- Of any other file the first 4 KiB are read, and the file is read in full only
  when they name key material: a PEM header (after at most a byte order mark
  and white space), a Java keystore magic, an OpenSSH container, an OpenPGP key
  packet, a DER certificate, a PKCS#7 or PKCS#12 container, or a bare DER key.
- The private key directories are read, and so are `dev` and `run`. Only `proc`
  and `sys` at the root are left out: they hold no certificates, and on a live
  root their entries alone can use up the entry limit.
- A file that only mentions PEM markers, as documentation does, is dropped
  unless a certificate in it can be read.
- A damaged certificate in a file that also holds a private key is not
  reported.
- OpenPGP public keys outside the table are not reported: cdxgen reads them
  itself.

A swept file gets `ca-store` when its path holds one of the CA store locations
above, `language-bundle` below a `certifi` or `botocore` directory,
`server-config` below `etc/nginx`, `etc/apache2`, `etc/httpd`, `etc/haproxy`,
`etc/letsencrypt`, `etc/kubernetes`, `etc/docker` or `etc/containerd`,
`java-truststore` for a path containing `cacerts` or ending in `.jks`,
`.jceks`, `.p12`, `.pfx` or `.truststore`, and `generic` otherwise. A file of
an `--extra-dir` directory that the extra walk reads stays `generic`.

The `host` command on Linux runs the table only, without the sweep.

**The scan never leaves the root.** Every file is opened through Go's
`os.Root`, which refuses a symlink leading outside the root in any path
component: an image whose `etc/pki` or `etc/ssl/cert.pem` links to a host
path is not credited with the host's certificates. Non-regular files (FIFOs,
devices, sockets) are skipped, and reported paths are always root-relative.

The sweep skips symlinks. A symlink in a CA store, blocklist or package
manager directory is resolved inside the root, as the scanned system would
resolve it: an absolute target starts at the scanned root, and at most 40 links
are followed. The certificates and public keys of the file it leads to get the
`sourceType` and `trustDomain` of the directory the link is in, and `path` names
the file, not the link.

Formats are detected by content, not extension. Binary containers are
recognized first (the JKS/JCEKS magic, the PKCS#12 PFX structure, DER
certificates, PKCS#7 SignedData per RFC 5652), so PEM text inside them (an
alias, an extension) cannot shadow their entries; then PEM `CERTIFICATE` (and
OpenSSL's legacy `X509 CERTIFICATE`), `TRUSTED CERTIFICATE` (the OpenSSL
`X509_CERT_AUX` trust and reject lists become `trustAcceptedPurposes` and
`trustRejectedPurposes`; OpenSSL rejects any purpose missing from the trust
list, so a certificate with an empty one is not trusted, and one that rejects
every purpose is distrusted), p11-kit files, `PKCS7`, and private keys (see below). Certificate
revocation lists are not certificates and are passed over, also between the
certificates of a DER file. Certificates with a negative serial number, which
Go rejects by default but OpenSSL and Java accept, are parsed
(`x509negativeserial=1`).

**Private keys.** Every private key is one `kind: "private-key"` material:
a PEM block, a DER file (PKCS#8, encrypted PKCS#8, SEC1, PKCS#1 RSA, the
OpenSSL DSA form) or an OpenSSH container. `format` is `RSA`, `EC`, `DSA`,
`PKCS8` or `OPENSSH`, with an `ENCRYPTED-` prefix for an encrypted PKCS#8 or
legacy PEM key. The material reports what the file says about the public side
of the key:

- `keyName`, `keyAlgorithmOid`, `keyBits` and `curve`, named as certificate
  keys are (`RSA-2048`, `ECDSA-P256` with curve `P-256`, `Ed25519`,
  `ML-DSA-65`), and `rsaPublicExponent` for RSA.
- `spkiSha256` and `spkiSha256Base64` when the file carries the public key,
  which matches the `spkiSha256` of a certificate built on it. PKCS#1, the
  OpenSSL DSA form and OpenSSH containers always do, SEC1 and PKCS#8 EC keys
  usually do. A PKCS#8 Ed25519, X25519, DSA or post-quantum key without a
  public key field does not, and nothing is derived from the private value.
- `keyEncrypted` for an OpenSSH container, which keeps its public key in the
  clear, and for an encrypted key. `kdf` and `cipher` describe the
  encryption; an encrypted PKCS#8 adds `encryptionAlgorithmOid`, `prf` and
  `kdfIterations`, and never names the algorithm of the key inside.

To read these facts the body of a key block or file is decoded in memory. The
private value is skipped by its length or walked over, never copied into the
report, a warning or an error, and the buffers that held the key are cleared.

**PKCS#12.** A PKCS#12 store is read by trustinspector's own reader, not by
go-pkcs12's `DecodeTrustStore`, which failed the whole store when one
certificate did not parse, when a certificate lacked the Java trust
attribute, when the store held any key, or when it had more than one safe.
The reader verifies the MAC with the public JDK default password
`changeit`, then the empty password, then every password the environment
variable `CDXGEN_KEYSTORE_PASSWORDS` carries (a comma-separated list;
whitespace around an item is trimmed and empty items are skipped, so a dozen
passwords or more work; a password that contains a comma, or that begins or
ends with a space, cannot be given this way; the values are never logged, and the warning for a
store nothing opens speaks of "no default or configured password" without
them). A store written without a MAC, as JDK `cacerts` since Java 9 is, needs
no password to list its certificates, but one that encrypts them is tried
with each password in turn. The reader walks every safe of the store
(at most 64), decrypts `encryptedData` safes (PBES2 with PBKDF2 and AES-CBC or
DES-EDE3-CBC, and the PKCS#12 PBE schemes with 3DES, RC2-128 and RC2-40), and
reads every `x509Certificate` bag, whether or not it carries the Java trust
attribute. A `keyBag` or `pkcs8ShroudedKeyBag` is **counted and never
decrypted or decoded**; each one is paired with the certificate carrying the
same `localKeyId` attribute (RFC 2985), reported in `keyPairings` with the
bag's `friendlyName` alias and the matched certificate's entry digest
(`certSha256`), so a consumer can tie a key entry to its certificate without
any key material leaving the store. A secret-key bag (`secretBag`, the OID
1.2.840.113549.1.12.10.1.5 bag `keytool -genseckey` writes) is counted in
`secretKeyEntries`, separately from `privateKeyEntries`, and its algorithm
and size are reported in `secretKeyAlgorithm` and `secretKeySize` (for
example `AES` and `256`) when the password opened the bag's shrouded value
and every readable secret key carries the same algorithm; the key bytes are
decrypted only to read the algorithm identifier and are zeroed, never
decoded or exported. At most 16 secret-key bags of one store are decrypted,
because each one costs its own key derivation; the rest are counted only, so
a store with more than 16 secret keys may report no algorithm. A `friendlyName`
is cut at 128 characters. The other bag types are ignored, and `safeContentsBag`
is followed two levels deep. PBKDF2 parameters without a `prf` field mean
hmacWithSHA1 (RFC 8018 appendix A.2), which is how keytool writes
`PBEWithHmacSHA1AndAES_256`. A store that no default or configured password
opens, or that declares more than 200,000 key-derivation iterations for its
MAC or an encrypted safe (the same limit for every scheme; keytool writes
10,000, OpenSSL 2,048), is reported as `kind: "keystore"` with
`cdx:crypto:keystoreReadable=false` and a warning. A file that is not a
readable PFX, or has more than 64 safes, gets a warning that says so rather
than one about passwords. One scan spends at most 20 million iterations on
PKCS#12 decoding (the secret-key bag's own decryption is charged against the
same budget), and the budget is charged per output block: a derivation
that needs several hash blocks (a 32-byte key from PBKDF2-HMAC-SHA1, a 3DES
key plus its IV from the PKCS#12 KDF) costs its iteration count once per
block. RC2 is not in
Go's standard library, so `internal/rc2` carries go-pkcs12's copy under its
BSD-3-Clause notice.

**JKS and JCEKS.** Stores are read from the OpenJDK on-disk layout directly,
listing trusted-certificate entries and the certificate chain of every
private-key entry. The key of a private-key entry is skipped by its length
prefix and never read. Each private-key entry gives one `keyPairings` row: its
alias (cut at 128 characters) and the `certSha256` of the first certificate of
its chain. The trailing integrity digest is **not** verified: a
store with a corrupted digest still lists its certificates. A JCEKS
secret-key entry, which `JceKeyStore` writes as a Java-serialized
`SealedObject` with no length to skip by, ends the walk with a warning.

**Keystore materials.** The store itself is a `kind: "keystore"` material when
it was not read in full (`cdx:crypto:keystoreReadable` is `false` when nothing
was read, `partial` when some certificates were), when it holds private-key
entries or secret-key entries, or when it holds no certificate at all. A file
named as a keystore with a damaged Java magic, and a PKCS#12 written with BER
lengths, are stores that were not read. `privateKeyEntries` counts the private-key
entries, `secretKeyEntries` the secret-key ones, and a store read in full
that holds either has `keystoreReadable=true`. A store with only
certificates, read in full, is not a material: its certificates are.

**OpenPGP public keys.** Every key packet of a keyring (primary keys and
subkeys alike) becomes one `kind: "public-key"` material. Every armoured block
of a file is read, and a key that cannot be read does not hide the keys after
it. An RSA, DSA or ElGamal key of version 4 that go-crypto refuses, such as an
RSA key with an exponent wider than 31 bits, is described from its packet. `algorithm` names
the OpenPGP public-key algorithm from the `packet.PublicKeyAlgorithm`
constants of the go-crypto version the module vendors: RSA, ElGamal, DSA,
ECDH, ECDSA, EdDSA, X25519, X448, Ed25519, Ed448, and the post-quantum
schemes of draft-ietf-openpgp-pqc this go-crypto knows (ML-DSA-65+Ed25519,
ML-DSA-87+Ed448, SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-256s,
ML-KEM-768+X25519, ML-KEM-1024+X448). An id this go-crypto does not define
stays `ALGO-<n>`. `curve` names the elliptic curve where the key
material reveals one, in the spelling of the CycloneDX registry: `P-256`,
`P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `brainpoolP384r1`,
`brainpoolP512r1`, `Curve25519` and `Curve448` for ECDH and ECDSA keys, and
`Ed25519`, `X25519`, `Ed448` and `X448` for the native algorithms (legacy
EdDSA reports `Ed25519`, the only curve go-crypto implements for it).
`keyStrength` is the key size in bits: for a key with a known curve the
curve's field size (a P-256 key is 256 bits, not the 515 bits its encoded
point occupies), and for RSA, DSA and ElGamal go-crypto's own length (2048
for a 2048-bit RSA key). The ML-DSA, SLH-DSA and ML-KEM algorithms report no
`keyStrength` and no `curve`: the length of a post-quantum public key is not
comparable with a classical key size. `createdAt` and
`expiresAt` follow the key's creation time and the key-lifetime signature
subpacket.

**Bounds.** Files over 16 MiB are skipped (and reads are capped, so a file
cannot grow past the check). Each table directory walk reads at most 20,000
files, visits at most 500,000 entries of any type and descends 12 levels. The
sweep has its own counters with the same file and entry limits and descends 64
levels. At most 20,000 OpenPGP keys and 20,000 p11-kit objects are read from one
file. A certificate has at most 100 accepted and 100 rejected trust purposes, and the
symbolic links of a scan are followed for at most 5 million path elements, each
link once. A bound hit that leaves something out adds an entry to the envelope's
`warnings` array, as does skipping issuer linking past 5,000 certificates.
`certs` mode holds the files it is given to the same size and regular-file
rules.

**Warnings for programs.** Every entry of the `warnings` array means that the
result is not complete. All modes also write each one to stderr as a line that
starts with a fixed prefix, and the exit status stays 0:

```text
cdxgen-warning: trust-materials-incomplete {"message":"file over 16 MiB skipped: /etc/ssl/certs/large.pem"}
```

The prefix is followed by a code and a JSON object, in the format that the
[trivy wrapper](../trivy/README.md) uses. `trust-materials-incomplete` is the only
code of trustinspector. There is one line for each entry, so at most 101.

**Limits.** cdxgen reads these itself in every mode, and trustinspector does
not: `kubernetes.io/tls` Secrets in YAML files, certificate pins of Android
network security XML files, SSH public key files, and OpenPGP and
SubjectPublicKeyInfo public keys outside the package manager locations.
trustinspector does not read the keys stored in an rpm database, GnuPG keybox
files (`pubring.kbx`) or the key files of opkg.
A file without one of the names above whose certificate or key starts after
other text is not found.

### Certificates Go refuses

`crypto/x509` is strict, and it refuses certificates that OpenSSL, Java,
browsers and most of the world's CA bundles accept: a curve Go does not
implement (brainpool, secp256k1, SM2, P-192), an RSA key without the NULL
parameters RFC 8017 requires or with an exponent wider than a machine
integer, a name string with an `@` in a `PrintableString`, a duplicated or
damaged extension, and more. Such a certificate used to vanish from the
report without a trace. Now **every certificate entry in a file becomes one
material**, whichever of three states it is in:

- **parsed**: `crypto/x509` accepted it. It has `parseIssues` only when its
  public key is damaged or insecure in a way Go does not check (below), or
  when data follows it in a PEM block or keystore entry, and it keeps every
  field either way.
- **lenient**: `crypto/x509` refused it, but a structural walk of
  `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }`
  (RFC 5280 section 4.1) succeeded. The material carries as many identity
  fields as the walk could read, and `parseIssues` lists why Go refused it.
- **unreadable**: not even the walk succeeds (invalid base64, truncated DER, a
  SEQUENCE that is not shaped like a certificate). The material still exists,
  with `readable: false`, `parseIssues: ["malformed-encoding"]`, the digest of
  the entry as `certSha256`, and the name `<file>#<n>`, where `<n>` is the
  entry's 1-based position among the certificate entries of that file. An
  envelope warning (`certificate <n> of <path> could not be read`) names it.

A certificate entry is a PEM block labelled `CERTIFICATE`, `X509 CERTIFICATE`
or `TRUSTED CERTIFICATE`, a top-level element of a DER file (each walked on
its own, so one bad element does not hide the others), an element of a PKCS#7
`certificates` set, a JKS or JCEKS trusted-certificate entry or chain
certificate, or a PKCS#12 `x509Certificate` bag. The walk accepts BER lengths
(non-minimal and indefinite, which OpenSSL reads) and never accepts a private
key, a CSR or any other SEQUENCE as a certificate. Binary files that merely
contain `-----BEGIN CERTIFICATE-----` as text (`--embedded`) yield only the
certificates that can be read.

`certSha256` is the SHA-256 of the outer Certificate element exactly as
stored, not re-encoded and not including bytes after it. For an unreadable PEM
entry it is the SHA-256 of the block text from the first `-` of `-----BEGIN`
through the last `-` of `-----END ...-----`, and for a binary container the
SHA-256 of the entry's bytes.

`parseIssues` holds fixed codes, never a parser message (Go's messages can
carry certificate content, such as a SAN URI with credentials in it):

| Code                                                | Meaning                                                                                   |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `rsa-parameters-not-null`                           | rsaEncryption parameters absent or not NULL (RFC 8017 appendix A.1)                       |
| `rsa-exponent-out-of-range`                         | a positive exponent Go cannot hold (wider than its `int`; see the note below the table)   |
| `rsa-exponent-not-positive`, `rsa-modulus-not-positive` | the exponent or the modulus is zero or negative                                       |
| `invalid-public-key`                                | other SubjectPublicKeyInfo damage: a BIT STRING with unused bits (whatever the key type, and before any other key code), a non-minimal RSA or DSA INTEGER, DSA parameters absent or not positive, EC parameters that are absent, NULL or not a readable OID, an X25519, X448, Ed25519, Ed448, ML-KEM, ML-DSA or SLH-DSA key with parameters or the wrong length, an ML-KEM coefficient of 3329 or more, an Ed25519 or Ed448 key that does not decode to a point |
| `low-order-public-key`                              | an X25519, X448, Ed25519 or Ed448 point of small order, in any encoding                   |
| `zero-public-key`                                   | an ML-DSA key whose t1, or an ML-KEM key whose t, is all zero                             |
| `ec-unsupported-curve`                              | a named curve Go does not implement                                                       |
| `ec-explicit-parameters`                            | ECParameters instead of a named curve (forbidden in PKIX by RFC 5480 section 2.1.1)       |
| `ec-compressed-point`                               | 02 or 03 and one coordinate of the curve's size, on a curve Go implements; the coordinate is not checked |
| `ec-invalid-point`                                  | any other point Go refuses: at infinity, hybrid, of the wrong length, with a coordinate that is not reduced, or not on the curve |
| `invalid-name-string`                               | a subject or issuer that does not parse, or has a value that is not valid for its string type |
| `duplicate-extension:<oid>`                         | the extension appears twice                                                               |
| `invalid-extension:<oid>`                           | the extension with that OID does not parse                                                |
| `malformed-extension-critical`                      | the critical BOOLEAN of an extension is not one octet of 0x00 or 0xff                     |
| `malformed-serial`, `invalid-version`, `malformed-validity` | the serial, version or validity is damaged                                        |
| `signature-algorithm-mismatch`                      | the inner and outer signature algorithms differ                                           |
| `trailing-data`                                     | bytes after the Certificate inside one PEM block or keystore entry                        |
| `non-der-encoding`                                  | BER lengths                                                                               |
| `malformed-encoding`                                | unreadable (above)                                                                        |
| `hash-ml-dsa-key-in-certificate`                    | a HashML-DSA key, which RFC 9881 section 8.3 forbids in certificates                      |
| `rejected`                                          | refused for a reason without a code: a damaged signature, algorithm OID or Extension structure |

When one certificate is found in several files, `parseIssues`,
`trustAcceptedPurposes` and `trustRejectedPurposes` are the sorted union over its
occurrences, so a code that belongs to a file rather than to
the certificate (`trailing-data` in one PEM block) is reported whichever
path sorts first.

`dnsNames` of a lenient certificate come from the SubjectAltName extension
only when the strict parser accepted that extension (the certificate does not
carry `invalid-extension:2.5.29.17` or `duplicate-extension:2.5.29.17`), and
only values that are 7-bit ASCII (IA5String) are listed.

**32-bit builds.** Go reads an RSA public exponent into an `int`. On
`GOARCH=386` and `arm` (the `linux-arm` release binary) that is 32 bits, so Go
refuses exponents of 2^31 and above and `rsa-exp-2p31plus1` is `lenient` with
`rsa-exponent-out-of-range` there, where a 64-bit build lists it as parsed. The
state and the code for exponents from 2^31 to 2^63 therefore depend on the
build; the key name, bits, hashes and every other field agree. The fixture
test expects the difference (`strconv.IntSize`).

Go's error text is mapped to a code in one place (`refusalCodes` in
`entries.go`), and `TestRefusalMessages` produces every mapped message with
the toolchain's own parser, so a Go upgrade that rewords one fails the test.
The code names the first defect in the order Go reads a certificate;
`low-order-public-key`, `zero-public-key` and `trailing-data` are added to it,
so a refusal does not hide a key that protects nothing. Where one
message covers several defects, the bytes decide: Go has one message for every
EC point that does not start with 04, one for all unreadable EC parameters,
and one for an RSA exponent that is wider than an `int` or not minimal. The
extension that Go refuses is found without reading its message: each extension
(at most 64) is parsed alone in a certificate that is otherwise valid, and the
first one refused is the one. Data that Go skips, such as elements after the
curve OID or after the value of an extension, is not an issue.

Go does not look inside every key type: it reads X25519, X448, Ed448, ML-KEM
and SLH-DSA keys as opaque octets, takes any 32 octets as an Ed25519 key, and
shifts away the unused bits of a BIT STRING. `keychecks.go` checks those keys
after the standards that define them: RFC 8410 and RFC 8032, FIPS 203 section
7.2 with RFC 9935, FIPS 204 with RFC 9881, and FIPS 205 with RFC 9909. The
standards accept keys of small order and all-zero keys, so those have codes of
their own: an exchange with such an X25519 key gives a known secret, and
anyone can sign for such an Ed25519 or ML-DSA key. An X25519 or X448 value that
is not reduced, a point on the twist and an Ed25519 point of mixed order are
valid keys and are not issues. The checks cover the keys of certificates only;
the public halves of private key files and OpenPGP keys have no `parseIssues`.

Names are printed as Go's `pkix.Name.String()` prints them, for lenient and
parsed certificates alike: the nine attribute types Go has a short name for
(`C`, `ST`, `L`, `STREET`, `POSTALCODE`, `O`, `OU`, `CN`, `SERIALNUMBER`), a
dotted OID for every other type (`DC` and `UID` included), `#` and the hex of
the DER element for a value that is not one of the six string types Go
parses (a VisibleString, an INTEGER), no escape for a NUL, and no output for
a named attribute with a non-string value.

A lenient certificate links to its issuer like any other: it keeps its
signature and raw TBS, and a parsed issuer verifies it. A lenient issuer whose
key Go cannot use links by authority and subject key identifier only
(`issuersUnverified`). A lenient self-issued certificate is `selfSigned` when
its signature verifies with the key the walk read, and `selfSignedUnverified`
under the existing key-identifier rule otherwise.

**Key names.** Both readers (and cdxgen) name keys from the
SubjectPublicKeyInfo: `RSA-<modulus bits>`, `RSA-PSS-<bits>`, `DSA-<p bits>`,
`ECDSA-P192` to `ECDSA-P521` for the five NIST curves, `SM2`,
`ECDSA-<registry name>` for any other curve in the CycloneDX cryptography
registry (the size of an X9.62 binary curve such as `c2pnb163v1` is the number
after `c2pnb`, `c2tnb` or `c2onb`) (`ECDSA-brainpoolP256r1`, `ECDSA-secp256k1`, `ECDSA-prime239v1`),
`ECDSA` for an explicit-parameters key or an unknown curve, `Ed25519`,
`Ed448`, `X25519`, `X448`, the post-quantum names, and the dotted OID for
anything else. The curve table is generated (`go generate`) from a snapshot of
the registry's curves, `testdata/curves-registry.json`, which a test compares
with cdxgen's `data/cryptography-defs.json` when `CDXGEN_CRYPTOGRAPHY_DEFS`
names it. An RSA or RSA-PSS key whose exponent is a positive INTEGER also gets
`rsaPublicExponent`, as a decimal string, or `oversized` past 4096 bits.

`features` in the envelope lists `certificate-parse-issues` for a binary that
behaves as described here, so a consumer can tell it from an older one that
shares the `report-2` schema.

### --embedded

Opt-in (`trustinspector-cdxgen rootfs --embedded <dir>` or on `certs`):
scan regular files that are ELF, Mach-O or PE binaries (magic check, at most
128 MiB) for embedded PEM `CERTIFICATE` blocks, reported with
`sourceType: "embedded-binary"`. DER-embedded certificates are out of scope.

### certs

```bash
trustinspector-cdxgen certs [--stdin] [--embedded] [--root <dir>] <file>...
```

Parse exactly the given files with the same parsers as `rootfs` (certificate
revocation lists are passed over, DER and OpenSSH private keys are reported),
with sourceType `generic` (host materials excepted). `--root` reports paths
relative to that directory with a leading `/`. This mode exists for cdxgen's
source CBOM, which passes a curated file list.

### paths

```bash
trustinspector-cdxgen paths <path> [path...]
```

Inspect signing/notarization state for selected binaries or apps. On macOS, this checks codesigning and notarization status. On Windows, this checks Authenticode signing and OS binary status.

### host

```bash
trustinspector-cdxgen host
```

Inspect host trust posture such as Gatekeeper (macOS) or WDAC active policies (Windows). This provides a high-level view of the host's trust configuration.

`host` also enumerates the host's trust stores into `materials`:

- **macOS**: `security find-certificate -a -p` on
  `/Library/Keychains/System.keychain` (`macos:System`) and
  `/System/Library/Keychains/SystemRootCertificates.keychain`
  (`macos:SystemRoots`); a certificate present in both carries both labels.
- **Windows**: one PowerShell call enumerating
  `Cert:\LocalMachine\{Root,CA,AuthRoot,Disallowed}`; certificates in
  `Disallowed` are OS-level distrust and get `sourceType: "ca-blocklist"`.
- **Linux**: the table part of the rootfs scan runs on `/` (without
  `--embedded` and without the sweep).

Both host readers use the same entry point and give the same warnings as
`certs` mode: a certificate that cannot be read at all is listed as an
unreadable material and reported as an envelope `warnings` entry (`certificate
<n> of <store> could not be read`), the PEM block limit is reported, and
bytes after a Windows store certificate are the `trailing-data` issue. A
certificate that only Go's parser refuses is listed with `parseIssues` (see
below).

### version

```bash
trustinspector-cdxgen version
trustinspector-cdxgen --version
```

Print the tool version. The released binaries stamp the package version at build time; a source build without the stamp reports `dev`.

### Exit codes

`0` success, `2` usage error (unknown command, unparseable flag, missing argument), `3` runtime error. `1` is reserved for expectations failures, which trustinspector has no gate of, following the suite convention kosi documents.

## JSON Output Shape

Each invocation returns a single JSON object. Only the field relevant to the selected command is populated.

### Common Property Object

All properties follow a consistent `{name, value}` format:

```json
{
  "name": "cdx:windows:authenticode:status",
  "value": "Valid"
}
```

### rootfs Response

The current shape is `trustinspector/report-2`. Every report-1 key keeps its
name and meaning, so a report-1 consumer parses report-2 unchanged; the
report-1 example below is kept as the compatibility reference.

Report-2 adds an `options` object (`{embedded, extraDirs}`) and a `warnings`
array, and certificate materials gain identity fields: `certSha256` (the
lowercase digest behind `fingerprint`), `spkiSha256` and
`spkiSha256Base64` (SHA-256 over the DER `SubjectPublicKeyInfo`, the value
a SPKI-based distrust list such as Go's CVE-2026-111943 set matches, and the
base64 form is the RFC 7469 pin format), `serialHex`, `version`, `role`
(`root`/`intermediate`/`leaf`), `selfSigned`, `pathLen`, `subjectKeyId`/
`authorityKeyId`, `keyUsage` (RFC 5280 §4.2.1.3 names), `extKeyUsage`,
`signatureAlgorithm` and `signatureAlgorithmOid` (so an SHA-1 signed
intermediate is visible downstream), `dnsNames` (capped at 20 with
`dnsNamesTruncated`), AIA/OCSP/CRL URLs, `policyOids`,
`hasNameConstraints`, `trustRejectedPurposes`, `keyName` (`RSA-2048`,
`ECDSA-P256`, `Ed25519`, `ML-DSA-65`, …), `keyBits` (absent for post-quantum
keys), `keyAlgorithmOid`, `keyParameterSet` (the parameter set a stateful
key states in its key body, `HSS-LMS-SHA256-N12-W4-H10` or
`XMSS-SHA2_10_256` for example), and `issuers`: the `certSha256` list of
certificates in the same report whose subject is this one's issuer and whose
key verified this one's signature (SHA-1 signatures included; the link means
"signed by this key"). Cross-signed twins share one `spkiSha256` and stay
separate materials; certificates are deduplicated by `certSha256` with
**every** location kept in `paths` and every location kind in `sourceTypes`.
`path` is the location that says most about the trust in the material: a place
that distrusts it, then a CA store, then a p11-kit trust source, then a package
manager location, then any other file, and last a binary that embeds the
certificate. Among equals it is the smallest path. What is distrusted in one
place has no `trustAcceptedPurposes`. The fields `sourceType`, `sha1`/`sha256` (that file's
digests), `trustDomain` and `fileExtension` follow it, so the report-1
meaning of those fields holds.

Post-quantum certificates (ML-DSA, RFC 9881; SLH-DSA, RFC 9909; ML-KEM,
RFC 9935) are named from their OIDs: `ML-DSA-65`, `SLH-DSA-SHA2-128s`,
`ML-KEM-768`. The names come from the shared table
`pqtable/crypto-pq-algorithms.json`, a byte-identical vendored copy of
cdxgen's `data/crypto-pq-algorithms.json` embedded with `//go:embed` and
pinned by `pqtable/checksums.sha256` (the cdxgen test of the same digest
guards the pair), so the Go side and the cdxgen side name a certificate
key with one voice. Go 1.27 parses ML-DSA but neither SLH-DSA nor ML-KEM,
so the names never come from `crypto/x509`. The table covers the pre-hash
forms too (HashML-DSA, HashSLH-DSA, RFC 9881 and RFC 9909) and the
composite ML-DSA registrations of RFC 10073, and the stateful hash-based
schemes of RFC 9708 and RFC 9802 (HSS-LMS, XMSS, XMSSMT). A key or
signature algorithm with no known name is named by its dotted OID
(pre-standard algorithms), and the table's rows carry the NIST IR 8547
categories.

**Signature verification.** `crypto/x509` verifies only the classical and
pure ML-DSA signatures, so every SLH-DSA, stateful and SM2 root used to be
reported as self-signed but unverified (`selfSignedUnverified: true`) with
its leaves linked by key identifier only. trustinspector now verifies the
rest itself: SLH-DSA and HashSLH-DSA through CIRCL, HSS/LMS (RFC 8554 with
the SP 800-208 and RFC 9858 parameter sets) and XMSS/XMSS^MT (RFC 8391)
through small verify-only implementations written for the purpose, since no
maintained Go library covers them, and SM2withSM3 and SM3withRSA through
`github.com/emmansun/gmsm`. A verified root loses `selfSignedUnverified`
and its leaves link into `issuers` for real, so a post-quantum PKI reads
like a working PKI. Two deliberate limits: a HashML-DSA signature stays
unchecked, because RFC 9881 section 8.3 forbids that key form in a
certificate (the SPKI gets the `hash-ml-dsa-key-in-certificate` parse
issue), and an SM2 failure reads as uncheckable rather than as damage,
because the certificate does not state the signer's distinguishing ID.
The verifier is tested against the RFC 9858 vectors, a two-level HSS chain
and the Bouncy Castle fixtures, and the certificate fixture scan asserts
that every SLH-DSA, stateful and SM2 root verifies and its leaves link to
it.

One history note for bisects: the commit that vendored the stateful rows
(`6da74315`) copied the table before its test was widened, so that commit
alone fails `pqtable_test.go` and the follow-up commit (`e9b242eb`) is
what makes the pair consistent again.

A certificate whose SPKI carries a HashML-DSA key form is reported with
`parseIssues: ["hash-ml-dsa-key-in-certificate"]`, the fact RFC 9881
section 8.3 states about it; cdxgen carries the code onto the certificate
component's `cdx:crypto:parseIssues` property. When Go cannot check a signature (an unimplemented algorithm,
or MD5):

- a certificate whose subject equals its issuer and whose authority key
  identifier is absent or equals its subject key identifier still counts as
  `selfSigned`, with `selfSignedUnverified: true`, so an SLH-DSA root is a
  `root`;
- a parent whose subject and key identifier match goes to
  `issuersUnverified`, never to `issuers`.

The report-1 `algorithm` and `keyStrength` fields are unchanged.

A report-2 certificate material, trimmed from a real run over a demo tree
(`trustinspector-cdxgen rootfs --embedded`), showing a cross-signed
intermediate found in a CA bundle, a certifi language bundle, an nginx
fullchain and a Go binary that embeds it, and the nginx private key, with the
facts about its public side:

```json
{
  "schema": "trustinspector/report-2",
  "tool": "trustinspector-cdxgen",
  "toolVersion": "dev",
  "features": ["certificate-parse-issues"],
  "options": {
    "embedded": true
  },
  "materials": [
    {
      "kind": "certificate",
      "path": "/etc/ssl/certs/ca-certificates.crt",
      "paths": [
        "/etc/nginx/ssl/fullchain.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/usr/lib/python3/dist-packages/certifi/cacert.pem",
        "/usr/local/bin/goapp"
      ],
      "name": "Shady Issuing CA 1",
      "trustDomain": "ca-store",
      "sourceType": "ca-store",
      "sourceTypes": [
        "ca-store",
        "embedded-binary",
        "language-bundle",
        "server-config"
      ],
      "fileExtension": "crt",
      "sha256": "f00fbadc161add02fe807f872176ef20369a341fd1331324ea95a39db6821742",
      "algorithm": "RSA",
      "keyStrength": 2048,
      "createdAt": "2026-10-20T13:15:05Z",
      "expiresAt": "2031-10-19T13:15:05Z",
      "fingerprint": "B7E3ADE96801C1F2D04689C57EA84188E1D9406A551FE6D0AE06B20E1E38155F",
      "subject": "CN=Shady Issuing CA 1,O=Shady CA",
      "issuer": "CN=Demo Root A,O=Demo Trust",
      "serial": "335341999633489949168156085538979015142032877912",
      "serialHex": "3abd415d68132d260ea1f960ed6fa5a5f9e12958",
      "format": "X.509",
      "certSha256": "b7e3ade96801c1f2d04689c57ea84188e1d9406a551fe6d0ae06b20e1e38155f",
      "spkiSha256": "67bae0308a72afe7de4f8f373b5f2c24c4f43d9b28576ff00c18bbecd15e65c4",
      "spkiSha256Base64": "Z7rgMIpyr+feT483O18sJMT0PZsoV2/wDBi77NFeZcQ=",
      "version": 3,
      "isCA": true,
      "selfSigned": false,
      "role": "intermediate",
      "pathLen": 0,
      "subjectKeyId": "4228ba74962e460561584d37649ca09498adf87a",
      "authorityKeyId": "6b94824c1b76af75856f1e4921e90cd37305482f",
      "issuers": [
        "a373d9950cc0387b2be327c527fe8fc036ad8f335704004da9e82a58286b70b5"
      ],
      "keyName": "RSA-2048",
      "keyBits": 2048,
      "keyAlgorithmOid": "1.2.840.113549.1.1.1",
      "keyUsage": ["keyCertSign", "cRLSign"],
      "signatureAlgorithm": "SHA256-RSA",
      "signatureAlgorithmOid": "1.2.840.113549.1.1.11",
      "issuingCertificateUrls": ["http://example.invalid/root.crt"],
      "crlDistributionPoints": ["http://example.invalid/root.crl"],
      "rsaPublicExponent": "65537"
    },
    {
      "kind": "private-key",
      "path": "/etc/nginx/ssl/privkey.pem",
      "paths": ["/etc/nginx/ssl/privkey.pem"],
      "sourceType": "server-config",
      "sourceTypes": ["server-config"],
      "format": "PKCS8",
      "keyName": "ECDSA-P256",
      "keyBits": 256,
      "keyAlgorithmOid": "1.2.840.10045.2.1",
      "curve": "P-256",
      "spkiSha256": "033972c3850cdfaf5d05c4e2449e1c2292ba5ddee1a0ec6a45d9fcd5d45bfb8e",
      "spkiSha256Base64": "Azlyw4UM369dBcTiRJ4cIpK6Xd7hoOxqRdn81dRb+44="
    }
  ]
}
```

The `host` mode adds `hostStores` labels (`macos:System`,
`macos:SystemRoots`, `windows:LocalMachine\Root`, `...\CA`,
`...\AuthRoot`, `...\Disallowed`) to certificate materials.

#### report-1 compatibility example (superseded)

```json
{
  "schema": "trustinspector/report-1",
  "tool": "trustinspector-cdxgen",
  "toolVersion": "4.0.1",
  "materials": [
    {
      "kind": "public-key",
      "path": "/usr/share/keyrings/debian-archive-keyring.gpg",
      "name": "debian-archive-keyring.gpg",
      "sha1": "...",
      "sha256": "...",
      "algorithm": "RSA",
      "keyStrength": 4096,
      "fingerprint": "...",
      "keyId": "...",
      "createdAt": "2024-01-01T00:00:00Z",
      "expiresAt": "2034-01-01T00:00:00Z",
      "trustDomain": "apt",
      "fileExtension": "gpg",
      "userIds": [
        "Debian Archive Automatic Signing Key <ftpmaster@debian.org>"
      ],
      "properties": [{ "name": "cdx:crypto:keyId", "value": "..." }]
    },
    {
      "kind": "certificate",
      "path": "/etc/ssl/certs/ca-certificates.crt",
      "name": "demo-root",
      "sha1": "...",
      "sha256": "...",
      "subject": "CN=demo-root,O=Example Org",
      "issuer": "CN=demo-root,O=Example Org",
      "serial": "42",
      "createdAt": "2023-11-14T22:13:20Z",
      "expiresAt": "2027-01-15T08:00:00Z",
      "trustDomain": "ca-store",
      "category": "ca-store",
      "format": "X.509",
      "fileExtension": "crt",
      "fingerprint": "...",
      "properties": [{ "name": "cdx:crypto:isCA", "value": "true" }]
    }
  ]
}
```

### paths Response

```json
{
  "inspections": [
    {
      "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "properties": [
        { "name": "cdx:windows:authenticode:status", "value": "Valid" },
        { "name": "cdx:windows:authenticode:isOSBinary", "value": "true" }
      ]
    }
  ]
}
```

On macOS the `properties` array instead contains keys such as `cdx:darwin:codesign:*` and `cdx:darwin:notarization:*`.

### host Response

```json
{
  "hostFindings": [
    {
      "kind": "windows-wdac-status",
      "name": "wdac-active-policies",
      "version": "0",
      "description": "C:\\Windows\\System32\\CodeIntegrity\\CiPolicies\\Active",
      "properties": [
        { "name": "cdx:windows:wdac:activePolicyCount", "value": "0" }
      ]
    }
  ]
}
```

`hostFindings[*]` may also include:

- `path` for file-backed findings such as individual WDAC policy files
- `sha256` for file-backed findings
- macOS Gatekeeper posture entries with `cdx:darwin:gatekeeper:*` properties

## Stability Notes

- The top-level object keys are stable: the envelope keys `schema` (report shape, currently `trustinspector/report-2`; every report-1 key keeps its meaning), `tool`, `toolVersion` and `features`, plus the payload keys `materials`, `inspections`, `hostFindings`, and the report-2 additions `options` and `warnings`
- `properties` is always an array of `{name, value}` objects when present
- Unknown future properties may be added, so downstream consumers should ignore keys they do not recognize
- Materials, `paths`, `sourceTypes`, `issuers`, `hostStores` and every other list are sorted; running the same scan twice produces byte-identical JSON

## CI Notes

The [helper egress test](../../.github/workflows/egress-test.yml) runs `rootfs` and `certs` under safer-exec with the network disabled and fails on any attempt to use it.

The repository test workflow includes a Windows smoke path that builds the helper, validates manifest generation, runs `trustinspector host`, and inspects a signed Windows system binary with `trustinspector paths`.
