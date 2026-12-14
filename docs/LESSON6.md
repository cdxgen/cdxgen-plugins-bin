# Lesson 6: Trust posture with trustinspector

## Learning objective

Inspect the trust surface of a container rootfs and of signed binaries with trustinspector, read its JSON envelope and payloads, watch a certificate Go refuses survive into the report, verify a post-quantum chain, and understand where cdxgen puts the findings in a BOM.

## Pre-requisites

- trustinspector built:

```bash
cd thirdparty/trustinspector
make all   # or: go build -o /tmp/trustinspector-cdxgen .
```

- an unpacked container image to inspect:

```bash
mkdir -p /tmp/rootfs
docker export $(docker create alpine:latest) | tar -C /tmp/rootfs -xf -
```

## Why trust anchors belong in a BOM

A container image ships more than packages. It ships the keyrings and CA stores its processes will trust at runtime, and the signing state of the binaries it will execute. An image with a stale CA bundle, an extra keyring, or an SHA-1 signed intermediate has a supply-chain surface that no package list will show. trustinspector makes that surface visible as structured evidence.

```mermaid
flowchart LR
  R[rootfs mode, keyrings and CA stores] --> J[(trust.json)]
  P[paths mode, codesign notarization Authenticode] --> J
  H[host mode, Gatekeeper and WDAC] --> J
  J --> C[cdxgen enrichment]
  C --> B[BOM properties with trust namespaces such as cdx darwin codesign]
```

## Inspect a rootfs

```bash
trustinspector-cdxgen rootfs /tmp/rootfs > /tmp/trust.json
jq '.materials | length' /tmp/trust.json
jq -r '.materials[] | [.type, .path] | @tsv' /tmp/trust.json | head
```

The scan walks system keyring files such as `/usr/share/keyrings`, CA stores such as `/etc/ssl/certs/ca-certificates.crt`, and private keyrings in user directories. Each material record carries SHA-1 and SHA-256 fingerprints, algorithm and key strength, and trust domain metadata. Two records of interest on a minimal Alpine image: the `alpine-keys` public keyring and the CA certificate bundle.

The fingerprints are the point. A CA bundle is boring; a CA bundle whose SHA-256 changed between two builds of the same tag is a story, and fingerprint records are what let you tell it.

The envelope tells you what the binary can do and what went wrong. `schema` names the report shape (`trustinspector/report-2`), `features` lists behaviours (`certificate-parse-issues`, `certificate-key-parameter-sets`), and `warnings` collects bound hits and unreadable entries. Check `warnings` before you trust a clean-looking count.

## Read every certificate, including the broken ones

`crypto/x509` refuses certificates that OpenSSL, Java and the browsers accept: brainpool and SM2 curves, RSA keys without NULL parameters, BER encodings. An inventory tool that dropped them would hide exactly the anchors a reviewer needs to see. trustinspector instead reports every certificate entry in one of three states: `parsed` when Go accepted it, `lenient` when a structural walk succeeded and `parseIssues` names why Go refused it, and `unreadable` when even the walk failed. Try the certificate lab the repository ships:

```bash
/tmp/trustinspector-cdxgen certs --root thirdparty/trustinspector \
  thirdparty/trustinspector/testdata/nonconformant/single/rsa-no-null.crt \
  thirdparty/trustinspector/testdata/nonconformant/single/ber-indefinite.crt \
  thirdparty/trustinspector/testdata/nonconformant/single/ec-brainpoolP256r1.crt \
  > /tmp/nc.json
jq -r '.materials[] | [.keyName, (.parseIssues | join(","))] | @tsv' /tmp/nc.json
```

All three come back as readable materials: `RSA-2048` with `rsa-parameters-not-null`, `RSA-2048` with `non-der-encoding` (the BER lengths OpenSSL reads), and `ECDSA-brainpoolP256r1` with `ec-unsupported-curve`, the name coming from the curve table generated out of the CycloneDX cryptography registry, which is why a curve Go does not implement still gets a proper name. The issues are fixed codes, never parser messages, because Go's error text can quote certificate content such as a SAN URI with credentials in it. A downstream rule can match `signatureAlgorithm` or a parse issue and fire; the tool itself judges nothing.

## Verify a post-quantum chain

Go verifies only classical and pure ML-DSA signatures, so an SLH-DSA or stateful root used to read as self-signed but unverified and its leaves linked by key identifier only, which looks exactly like a broken chain. trustinspector now verifies those signatures itself: SLH-DSA and HashSLH-DSA through CIRCL, HSS/LMS and XMSS/XMSS^MT through verify-only implementations written for the purpose, and SM2 signatures through gmsm. Run it over the repository's post-quantum lab:

```bash
/tmp/trustinspector-cdxgen certs --root thirdparty/trustinspector \
  thirdparty/trustinspector/testdata/pqc/slhdsa-root.pem \
  thirdparty/trustinspector/testdata/pqc/slhdsa-int.pem \
  thirdparty/trustinspector/testdata/pqc/xmss-root.pem \
  thirdparty/trustinspector/testdata/pqc/sm2-root.pem \
  > /tmp/pqc.json
jq -r '.materials[] | [.keyName, .role, .selfSigned, (.selfSignedUnverified // false), (.keyParameterSet // "-"), (.parseIssues | join(","))] | @tsv' /tmp/pqc.json
```

What you should see, and why each column matters:

| keyName | role | selfSigned | unverified | paramSet | parseIssues |
| --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | root | true | false | - | - |
| ECDSA-P256 | intermediate | false | false | - | - |
| XMSS | root | true | false | XMSS-SHA2_10_256 | - |
| SM2 | root | true | false | - | ec-unsupported-curve |

The SLH-DSA root verifies, so `selfSignedUnverified` stays unset. The intermediate is a plain ECDSA certificate whose issuer is that root, and its `issuers` array links to the root's `certSha256` through a verified SLH-DSA signature: the chain reads as working. The XMSS root states its parameter set in its key body, and `keyParameterSet` carries it, because the parameter set is the difference between two keys a policy might want to treat differently. The SM2 root is the two systems meeting: `crypto/x509` refuses the curve (so the material is `lenient` with a parse issue), and the verifier still checks its signature through gmsm. HashML-DSA is the deliberate exception: RFC 9881 forbids that key form in certificates, so it is reported, not verified.

## Keystores and keyrings

PKCS#12 stores open with the public JDK default password `changeit`, then the empty password, then anything you list in `CDXGEN_KEYSTORE_PASSWORDS` (comma separated; the values are never logged or written to the report):

```bash
CDXGEN_KEYSTORE_PASSWORDS=s3cretpw \
  /tmp/trustinspector-cdxgen certs --root thirdparty/trustinspector \
  thirdparty/trustinspector/testdata/keystores/custom.pfx > /tmp/p12.json
jq '.materials[] | select(.kind == "keystore") | {privateKeyEntries, secretKeyEntries, keyPairings}' /tmp/p12.json
```

The store reports one `privateKeyEntries` count and a `keyPairings` row that ties the key bag to the certificate carrying the same RFC 2985 `localKeyId`, by alias and certificate digest. The key itself is never decrypted; tying a key to its certificate is a fact about the store, not about the key. Swap in `testdata/keystores/secret.p12` and you get `secretKeyEntries: 1` with `secretKeyAlgorithm: AES` and `secretKeySize: 256`: the bag is decrypted only far enough to read its algorithm identifier, and the bytes are zeroed after. A store nobody can open still appears as a `kind: "keystore"` material with `cdx:crypto:keystoreReadable` false, so an unreadable store is visible rather than absent.

OpenPGP keyrings become one public-key material per key packet. The repository's `testdata/openpgp/` fixtures show the naming at work: an Ed25519 key reads `EdDSA`/`Ed25519`/`256` (the strength is the curve's field size, not the encoded point length), and a post-quantum draft key reads `ML-DSA-65+Ed25519` with no strength, because a post-quantum key length is not comparable with a classical one.

## Inspect signed binaries

On a macOS machine:

```bash
trustinspector-cdxgen paths /Applications/Some.app > /tmp/signing.json
jq '.inspections' /tmp/signing.json
```

The inspection records codesigning and notarization state with properties in the `cdx:darwin:codesign:*` and `cdx:darwin:notarization:*` namespaces. On Windows, the same mode reads Authenticode signatures and OS binary status into `cdx:windows:authenticode:*`. On Linux, `paths` findings are naturally sparse; the mode exists for the platforms where it answers a real question.

## Inspect the host

```bash
trustinspector-cdxgen host > /tmp/host.json
jq '.hostFindings' /tmp/host.json
```

macOS reports Gatekeeper posture and the system keychains. Windows reports active WDAC policies, including the policy count under `cdx:windows:wdac:activePolicyCount`, and the `Cert:\LocalMachine` stores, with `Disallowed` certificates flagged as `ca-blocklist`. This is the mode behind cdxgen's host-level scans, where the question is what the machine that built or runs the artifact would actually accept.

## Where the data goes

Run through cdxgen, the findings stop being a sidecar file and become properties on the BOM: rootfs materials enrich container components, signing inspections attach to the components those paths belong to, and host findings land in metadata. The JSON is intentionally merge-friendly and data only; cdxgen parses it and never executes anything from it.

If you build your own pipeline instead, the shape is simple: one JSON object, the envelope (`schema`, `tool`, `toolVersion`, `features`) and five payload keys (`materials`, `inspections`, `hostFindings`, plus `options` and `warnings`), stable property namespaces, and byte-identical output for the same scan. Point a custom build at cdxgen with `TRUSTINSPECTOR_CMD`.

## What trustinspector will not do

It reports what trust material exists and what signatures say. It does not pin repositories, validate a chain against a policy you did not give it, or decide whether a WDAC policy is any good. Judgment lives in your pipeline; evidence lives here.

Next: [Lesson 7, build, package, and publish the binaries](LESSON7.md).
