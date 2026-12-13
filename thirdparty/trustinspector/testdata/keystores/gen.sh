#!/usr/bin/env bash
# Regenerate the committed PKCS#12 fixtures in this directory with real tools.
#
#   testdata/keystores/gen.sh
#
# Every store is written by keytool (JDK 17+) or openssl (3.x) run on this
# machine; nothing here is hand-edited. Private keys are created in a scratch
# directory that is deleted on exit and never copied into this directory. The
# store passwords are the public JDK default "changeit" and the throwaway
# fixture password "s3cretpw", both documented in README.md; no other secret
# is embedded in any fixture.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf "$SCRATCH"' EXIT
P="$SCRATCH"

KEYTOOL=${KEYTOOL:-keytool}
OPENSSL=${OPENSSL:-openssl}

rm -f "$HERE"/*.p12 "$HERE"/*.pfx 2>/dev/null || true

# plain.p12: one RSA private-key entry with its certificate chain, written by
# keytool with the public JDK default password. The key and certificate bags
# carry the same localKeyId attribute, which is what the reader pairs on.
"$KEYTOOL" -genkeypair -alias plain -keyalg RSA -keysize 2048 \
  -dname "CN=Plain Entry,O=Keystore Fixtures" -validity 90 \
  -keystore "$HERE/plain.p12" -storetype PKCS12 -storepass changeit -noprompt >/dev/null

# secret.p12: one AES-256 secret-key entry from keytool -genseckey. The
# secret key is stored as a secret-key bag (OID 1.2.840.113549.1.12.10.1.5)
# holding a shrouded PKCS#8 value; the store has no private-key entry at all.
"$KEYTOOL" -genseckey -alias secret1 -keyalg AES -keysize 256 \
  -keystore "$HERE/secret.p12" -storetype PKCS12 -storepass changeit -noprompt >/dev/null

# manysecret.p12: twenty AES-128 secret-key entries, more than the reader
# decrypts in one store.
for n in $(seq 1 20); do
  "$KEYTOOL" -genseckey -alias "secret$n" -keyalg AES -keysize 128 \
    -keystore "$HERE/manysecret.p12" -storetype PKCS12 -storepass changeit -noprompt >/dev/null
done

# openssl.p12: the same shape as plain.p12, written by openssl, so the
# key-cert pairing is checked against a second writer.
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$P/openssl.key" \
  -out "$P/openssl.crt" -days 90 -subj "/CN=OpenSSL Entry/O=Keystore Fixtures" 2>/dev/null
"$OPENSSL" pkcs12 -export -inkey "$P/openssl.key" -in "$P/openssl.crt" -name openssl \
  -passout pass:changeit -out "$HERE/openssl.p12" 2>/dev/null

# custom.pfx: a store whose password is not a default one. The reader must
# stay unreadable until CDXGEN_KEYSTORE_PASSWORDS carries "s3cretpw".
"$KEYTOOL" -genkeypair -alias custom -keyalg RSA -keysize 2048 \
  -dname "CN=Custom Password,O=Keystore Fixtures" -validity 90 \
  -keystore "$HERE/custom.pfx" -storetype PKCS12 -storepass s3cretpw -noprompt >/dev/null

echo "keystore fixtures written to $HERE"
ls -la "$HERE"
