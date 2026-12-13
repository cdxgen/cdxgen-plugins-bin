# PKCS#12 keystore fixtures

All files in this directory are produced by `./gen.sh` (never hand-edited)
with the real tools below. Private keys are generated in a scratch directory
and deleted; the committed stores hold one private key or secret key each, of
the throwaway kind a test generates in seconds.

Tool versions at generation time (recorded on 2026-12-11):

- keytool: JDK keytool 27 (27.0.1)
- openssl: OpenSSL 4.1.0 23 Oct 2026

The exact commands are the ones `gen.sh` runs:

```sh
keytool -genkeypair -alias plain -keyalg RSA -keysize 2048 \
  -dname "CN=Plain Entry,O=Keystore Fixtures" -validity 90 \
  -keystore plain.p12 -storetype PKCS12 -storepass changeit -noprompt
keytool -genseckey -alias secret1 -keyalg AES -keysize 256 \
  -keystore secret.p12 -storetype PKCS12 -storepass changeit -noprompt
openssl req -x509 -newkey rsa:2048 -nodes -keyout openssl.key \
  -out openssl.crt -days 90 -subj "/CN=OpenSSL Entry/O=Keystore Fixtures"
openssl pkcs12 -export -inkey openssl.key -in openssl.crt -name openssl \
  -passout pass:changeit -out openssl.p12
keytool -genkeypair -alias custom -keyalg RSA -keysize 2048 \
  -dname "CN=Custom Password,O=Keystore Fixtures" -validity 90 \
  -keystore custom.pfx -storetype PKCS12 -storepass s3cretpw -noprompt
```

Contents:

| File | What it is | Password |
|---|---|---|
| plain.p12 | one RSA private-key entry with its certificate (keytool) | `changeit` |
| secret.p12 | one AES-256 secret-key entry from `keytool -genseckey`, no private-key entry | `changeit` |
| manysecret.p12 | twenty AES-128 secret-key entries (keytool), more than the reader decrypts | `changeit` |
| openssl.p12 | one RSA private-key entry with its certificate (openssl) | `changeit` |
| custom.pfx | one RSA private-key entry, written with a non-default password | `s3cretpw` |

The passwords are fixture values, not secrets: `changeit` is the public JDK
default and `s3cretpw` exists so the `CDXGEN_KEYSTORE_PASSWORDS` tests can
prove a store opens only when the configured password is present, and that no
report ever carries the password itself.
