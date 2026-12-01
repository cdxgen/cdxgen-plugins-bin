# Nonconformant certificate fixtures (cdxgen issue 4929)

These files are the lab for https://github.com/cdxgen/cdxgen/issues/4929: 86
generated certificates that each bend one field of an otherwise valid
certificate, two files taken from the issue itself, and the containers built
from them. `cdxgen/cdxgen` carries the same bytes in
`test/data/cbom-nonconformant/`, so both repositories test the same
certificates.

The files are regenerated, not hand-edited. Do not change a fixture by hand:
change the generator and run it again, then update the expectations in
`nonconformant_test.go`.

## Layout

- `single/<name>.crt` (PEM) and `single/<name>.der`: one certificate per file.
  `lab-ca` signs every other certificate (RSA-2048). `manifest.json` has the
  SHA-256 of each DER file as the generator wrote it; for
  `trailing-data-in-der` that includes the two zero bytes after the
  certificate.
- `single/issue-no-null.crt` is the certificate from the issue body, verbatim
  (self-signed, RSA-2048, no NULL parameters). `single/issue-refused-exponent.crt`
  has the public exponent 2^64+1, made as in the issue with
  `openssl req -pkeyopt rsa_keygen_pubexp:18446744073709551617`. These two
  files have no `.der` and are not written by `gen.mjs`.
- `containers/`: PEM bundles, concatenated DER, PKCS#7 in DER and PEM, eight
  PKCS#12 variants, JKS, JCEKS, a keytool PKCS#12, `TRUSTED CERTIFICATE`
  files, the legacy `X509 CERTIFICATE` label, and a bundle with a corrupt
  block.

No private key is committed. `gen.mjs` writes only certificates, generating a
new key for each on every run, so the hashes change when it is run again.
Fixtures that need a private key (a PKCS#12 or JKS keystore with a key entry)
are built in the tests, in a temporary directory.

## Regenerating

```sh
node gen.mjs <out>          # writes <out>/single and <out>/manifest.json
./containers.sh <out>       # writes <out>/containers from <out>/single
```

`containers.sh` needs OpenSSL 3.2 or later (for `-jdktrust`) and `keytool`.
The committed run used Node 26.13.1, OpenSSL 3.5.9 and keytool from JDK
26.0.2; the expectations in the tests were checked against OpenSSL 4.1.0, Go
1.27.4's `crypto/x509` and Node 26.13.1. After regenerating, copy the
output over `single/`, `containers/` and `manifest.json`, add the two
`issue-*` files back, and copy the same bytes to
`test/data/cbom-nonconformant/` in cdxgen.
