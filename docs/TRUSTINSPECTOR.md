# trustinspector: trust posture inspection

trustinspector inspects trust material and code-signing state on hosts and in unpacked root filesystems. It is a custom helper maintained by the cdxgen team, built in Go, and shipped as `trustinspector-cdxgen-<platform-tuple>`.

Its output is deliberately not a CycloneDX document. It emits stable, merge-friendly JSON designed to be consumed by cdxgen's enrichment pipeline, which turns findings into properties on the right BOM components.

## Modes

```bash
trustinspector-cdxgen rootfs [--extra-dir <rel>] [--embedded] <dir>  # trust anchors in an unpacked rootfs
trustinspector-cdxgen certs [--stdin] [--embedded] [--root <dir>] <file>...  # parse exactly these files
trustinspector-cdxgen paths <path> [path...]                         # signing state for specific binaries or apps
trustinspector-cdxgen host                                          # host trust posture and trust stores
```

`rootfs` scans the system CA directories (Debian, RHEL/Fedora and p11-kit layouts, including blocklists), Java trust stores (JKS, JCEKS, PKCS#12 `cacerts`), the keys of package managers (apt, rpm, apk, pacman, xbps and Gentoo's release key), language bundles (`certifi`/botocore/ruby `cacert.pem`), and server config trees (nginx, Apache, HAProxy, letsencrypt, Kubernetes, containerd, Docker, Envoy, Traefik), each tagged with a `sourceType`. It then sweeps the rest of the tree, the system private key directories included, for certificates, keystores and private keys, choosing files by name and by their first bytes as cdxgen's own reader does. `--extra-dir` adds more directories; `--embedded` also scans ELF/Mach-O/PE binaries for embedded PEM certificates. A private key is reported with its algorithm, size, curve and, when the file carries the public key, its `spkiSha256`; the private value never reaches the report. This mode matters for container BOMs: the trust anchors an image ships are part of its supply-chain surface.

`certs` parses exactly the files it is given with the same parsers and reports paths relative to `--root`; cdxgen's source CBOM uses it for curated file lists.

`paths` inspects code-signing and notarization state for specific files. On macOS it runs `codesign` checks and looks for notarization. On Windows it reads Authenticode signatures and flags OS binaries.

`host` reports the posture of the machine itself (Gatekeeper status on macOS, active WDAC policies on Windows) and enumerates the host's trust stores into `materials`: the macOS system keychains (`security find-certificate -a -p`) and the Windows `Cert:\LocalMachine\{Root,CA,AuthRoot,Disallowed}` stores (a `Disallowed` certificate is OS-level distrust, `sourceType: ca-blocklist`). On Linux `host` reads the directories of the rootfs table on `/`, without the sweep.

## Output structure

A single JSON object with an identifying envelope and five payload keys, of which the last two depend on mode. `schema` names the report shape (currently `trustinspector/report-2`; every report-1 key keeps its meaning), `tool`/`toolVersion` identify the binary that produced it, and `features` lists behaviours a consumer can detect (`certificate-parse-issues`, `certificate-key-parameter-sets`); the payload keys stay at the top level so existing consumers keep parsing unchanged.

| Key            | Contents                                                                                                              |
| -------------- | --------------------------------------------------------------------------------------------------------------------- |
| `materials`    | trust material: certificates, keyrings, keystores, public keys and private keys, with digests, algorithm, strength and trust domain |
| `inspections`  | per-path signing state with properties like `cdx:darwin:codesign:*` and `cdx:windows:authenticode:*`                  |
| `hostFindings` | host posture with properties like `cdx:windows:wdac:activePolicyCount` and `cdx:darwin:gatekeeper:*`                  |
| `options`      | the scan options (`embedded`, `extraDirs`)                                                                            |
| `warnings`     | bound hits (files over 16 MiB, tree size/depth limits; 12 levels below a table directory, 64 for the sweep), skipped issuer linking, unreadable stores and entries         |

The report is written through a streaming walker: the `materials`, `inspections`, `hostFindings` and `warnings` arrays are encoded one element at a time, so a host with a large CA store never holds a second, encoded copy of the whole report in memory. Reports are deterministic; running the same scan twice produces byte-identical JSON.

Certificate materials carry identity fields for distrust matching: `certSha256`, `spkiSha256` (SHA-256 over the DER `SubjectPublicKeyInfo`, the value a SPKI-based distrust list such as Go's CVE-2026-111943 set matches, with the RFC 7469 pin form in `spkiSha256Base64`), `role` (root/intermediate/leaf), `selfSigned`, SKI/AKI, `keyUsage` and `extKeyUsage`, `keyName`/`keyBits`/`keyAlgorithmOid` (plus `rsaPublicExponent` for RSA and RSA-PSS keys), `signatureAlgorithm`/`signatureAlgorithmOid`, and `issuers` (the certificates in the same report whose key verified this one's signature). A stateful key also names the parameter set its key body states in `keyParameterSet` (`HSS-LMS-SHA256-N12-W4-H10`, `XMSS-SHA2_10_256`, and their friends). Certificates are deduplicated by `certSha256`; every location is kept in `paths` with its `sourceTypes`, and cross-signed twins share one `spkiSha256`. See `thirdparty/trustinspector/README.md` for the full field list and a real example.

## Reading every certificate, including the ones Go refuses

`crypto/x509` is strict, and it refuses certificates that OpenSSL, Java, browsers and most of the world's CA bundles accept: brainpool and SM2 curves, RSA keys without NULL parameters, an `@` in a `PrintableString`, duplicated or damaged extensions. Such a certificate used to vanish from the report without a trace, which is the worst outcome for an inventory tool: the trust anchor an image ships is exactly the thing a reviewer needs to see, damaged or not. Every certificate entry in a file now becomes one material, in one of three states:

```mermaid
flowchart TB
  E["One certificate entry<br/>PEM block, DER element, PKCS7 member,<br/>keystore entry, PKCS12 bag"] --> P{crypto/x509 parse}
  P -->|accepted| PARSED["parsed<br/>full identity, key usage, issuer links"]
  P -->|refused| W{structural walk of the RFC 5280 Certificate SEQUENCE}
  W -->|succeeds| LENIENT["lenient<br/>whatever the walk could read,<br/>parseIssues names why Go refused"]
  W -->|fails| UNREAD["unreadable<br/>readable false, digest as certSha256,<br/>name file-n"]
  PARSED --> R[(materials)]
  LENIENT --> R
  UNREAD --> R
```

A `parsed` certificate keeps every field, and has `parseIssues` only when data follows it in its PEM block or keystore entry, or when its public key is damaged or insecure in a way Go does not check (`invalid-public-key`, `low-order-public-key`, `zero-public-key`). A `lenient` one carries as many identity fields as the structural walk could read, and `parseIssues` lists fixed codes (`rsa-parameters-not-null`, `ec-unsupported-curve`, `duplicate-extension:<oid>`, `non-der-encoding` for BER lengths, and so on) rather than parser messages, because Go's error text can quote certificate content such as a SAN URI with credentials in it. An `unreadable` entry still exists, with `readable: false`, the digest of the stored bytes as its `certSha256`, and a name of the form `<file>#<n>`; an envelope warning names it too. The walk accepts BER lengths (non-minimal and indefinite, which OpenSSL reads) and never mistakes a private key or a CSR for a certificate.

The lenient state is not a second-class citizen. Its key usages and extended key usages are read with the same name table the strict parser uses, so the two readers spell `id-kp-codeSigning` the same way; a damaged EKU child extension does not hide the key usages a sibling extension carries; and a lenient certificate links to a parsed issuer like any other, because its signature and raw TBS are kept. Trust domains are read from the same directory coverage table cdxgen keeps, in the same order, so the helper's report and cdxgen's own fallback agree on whether a certificate sits in a system CA store, a repository keyring, or neither; a project directory that merely carries a name like `keyrings` reads `generic` on both sides. The lenient reader is fuzzed in CI, and the fixture suite pins the extensions of malformed certificates, so a Go upgrade that rewords an error shows up as a changed code instead of a silently shifted report.

## Naming and verifying post-quantum, stateful and GM signatures

Names and verification are two separate problems. Go 1.27 parses ML-DSA but neither SLH-DSA nor ML-KEM, and no Go release parses the stateful hash-based schemes at all, so neither the names nor the signature checks can come from `crypto/x509`.

Names come from a shared table, `pqtable/crypto-pq-algorithms.json`, a byte-identical vendored copy of cdxgen's `data/crypto-pq-algorithms.json`, embedded with `//go:embed` and pinned by a checksum file the two repositories' tests guard. One table means the Go helper and cdxgen name the same key with one voice. It covers ML-DSA, SLH-DSA and ML-KEM (RFC 9881, 9909, 9935), the pre-hash forms HashML-DSA and HashSLH-DSA, the composite ML-DSA registrations of RFC 10073, and the stateful hash-based schemes of RFC 9708 and RFC 9802 (HSS-LMS, XMSS, XMSS^MT), with the NIST IR 8547 categories carried alongside. An algorithm the table does not know is named by its dotted OID.

Verification is trustinspector's own work, because `crypto/x509` verifies only classical and pure ML-DSA signatures. Without it, every SLH-DSA, stateful or SM2 root was reported as self-signed but unverified and its leaves were linked by key identifier only, which reads exactly like a broken chain in the report. The helper now checks SLH-DSA and HashSLH-DSA through CIRCL, HSS/LMS (RFC 8554 with the SP 800-208 and RFC 9858 parameter sets) and XMSS/XMSS^MT (RFC 8391) through small verify-only implementations written for the purpose, and SM2withSM3 and SM3withRSA through the gmsm library. A verified root is `selfSigned` with no `selfSignedUnverified` flag and its leaves link into `issuers` for real, so a post-quantum PKI reads like a working PKI; a parent whose signature still cannot be checked goes to `issuersUnverified`, never to `issuers`. Two deliberate limits: HashML-DSA stays unchecked because RFC 9881 section 8.3 forbids it in certificates (a certificate carrying it is reported with the `hash-ml-dsa-key-in-certificate` parse issue), and an SM2 failure reads as uncheckable rather than broken, because the certificate does not state the signer's distinguishing ID.

```mermaid
flowchart LR
  SIG{signature algorithm} --> A["ML-DSA<br/>via crypto/x509"]
  SIG --> B["SLH-DSA and HashSLH-DSA<br/>via CIRCL"]
  SIG --> C["HSS/LMS, RFC 8554 with SP 800-208<br/>and RFC 9858 sets<br/>verify-only implementation"]
  SIG --> D["XMSS and XMSSMT, RFC 8391<br/>verify-only implementation"]
  SIG --> E["SM2withSM3 and SM3withRSA<br/>via gmsm"]
  SIG --> F["HashML-DSA in a certificate<br/>forbidden by RFC 9881,<br/>reported not verified"]
  A --> V[issuers and selfSigned decided from verification]
  B --> V
  C --> V
  D --> V
  E --> V
```

## Keystores and keyrings

PKCS#12 stores are read by trustinspector's own reader rather than by the library that refuses a whole store when one entry looks unusual. The reader verifies the MAC with the public JDK default password `changeit`, then the empty password, then every password the environment variable `CDXGEN_KEYSTORE_PASSWORDS` carries, a comma-separated list tried in both UTF-8 and BMPString form; the values are never logged or written to the report. Every safe is walked and every certificate bag is read whether or not it carries the Java trust attribute. Key bags and shrouded key bags are never decrypted: each is paired with the certificate carrying the same RFC 2985 `localKeyId` and reported in `keyPairings` with its alias and the certificate's digest, so a consumer can tie a key to its certificate without any key material leaving the store. Secret-key bags are counted in `secretKeyEntries`, and up to sixteen per store are decrypted only far enough to read the algorithm identifier and size (`secretKeyAlgorithm`, `secretKeySize`), after which the bytes are zeroed. An iteration cap of 200,000 per derivation and a scan-wide budget of 20 million cover every scheme, so a hostile store cannot spend the reader's time.

JKS and JCEKS stores are read from the OpenJDK on-disk layout, and each private-key entry is paired in `keyPairings` with the first certificate of its chain. The trailing integrity digest is not verified, so a store with a corrupted digest still lists its certificates, and the store itself becomes a `kind: "keystore"` material when it was not read in full (`cdx:crypto:keystoreReadable` is `partial` or `false`) or when it holds key entries. A store with only certificates, read in full, is not a material: its certificates are. A store with nothing in it is one.

OpenPGP keyrings become one `kind: "public-key"` material per key packet, primary keys and subkeys alike. Algorithm names come from one table that covers every id the vendored go-crypto defines, including the post-quantum draft ids (ML-DSA-65+Ed25519, SLH-DSA-SHAKE-128s, ML-KEM-768+X25519 and friends); curves are spelled the way the CycloneDX registry spells them (`P-256`, `brainpoolP256r1`, `Curve25519`, `Ed25519`), and `keyStrength` for a curved key is the field size, so an Ed25519 keyring reads EdDSA/Ed25519/256. Post-quantum OpenPGP keys report no strength, because the length of a post-quantum public key is not comparable with a classical one.

The keys of apk and xbps are not OpenPGP keys. They become `kind: "public-key"` materials with `format: "SPKI"` and are identified by `spkiSha256` instead of a fingerprint. In the package manager directories the contents decide, so a key file of any name is found.

## Trusted, distrusted and neither

A certificate on disk is not always a trusted one. `trustDomain` is `ca-store` for the certificates of a system CA store and `ca-distrusted` for those the system distrusts, either because they are in a blocklist directory or because a p11-kit file or an OpenSSL `TRUSTED CERTIFICATE` block says so. Distrust in one place wins over trust in another, as it does on the system itself. A certificate that a store lists without trusting it has the `sourceType` `ca-deselected` and the trust domain `generic`. A policy that counts trust anchors should therefore select `ca-store` and not every domain other than `generic`.

## What belongs in a trust review

Two categories of material are inspected: public keys (keyring files, signing keys, CA trust stores) and X.509 certificates (CA, intermediate, and leaf). For each, the JSON records identity and strength facts that downstream policy can act on: an SHA-1 signed intermediate in a container image is a finding a human wants surfaced (its `signatureAlgorithm` is recorded so a rule can fire), not a judgment the tool makes silently. A certificate `crypto/x509` refuses is equally a fact worth having: `parseIssues` says what kind of damage it carries, and the report says it in a fixed vocabulary a rule can match.

Scans never leave the scanned root: files are opened through Go's `os.Root`, which refuses symlinks leading outside it in any path component. A symlink in a trust store or key directory is resolved inside the root, and only regular files are read, so an image cannot point trustinspector at the host's own trust stores.

## Wiring it into a pipeline

cdxgen invokes trustinspector for container and host-level scans when the binary is available, so the usual answer is: nothing to do, the properties appear on the BOM. To drive it directly, for example to audit every image rootfs unpacked in CI:

```bash
trustinspector-cdxgen rootfs ./unpacked-image > trust.json
jq '.materials | length' trust.json
jq '.inspections' trust.json
```

PKCS#12 stores that do not open with the default passwords can be read by listing candidates in `CDXGEN_KEYSTORE_PASSWORDS` (comma separated; the values are never logged or reported). Custom builds are honored with `TRUSTINSPECTOR_CMD`.

## Platforms

linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-amd64, darwin-arm64, windows-amd64, and windows-arm64. Rootfs inspection works everywhere; `paths` and `host` produce platform-specific findings and degrade gracefully elsewhere.
