#!/usr/bin/env bash
# Regenerate the committed OpenPGP fixtures in this directory with real tools.
#
#   testdata/openpgp/gen.sh
#
# The RSA and Ed25519 keyrings are exported from a short-lived GNUPGHOME under
# /tmp by the local gpg; the post-quantum keyrings are produced by
# gen-pqc-keys.go with the ProtonMail/go-crypto version the module vendors
# (the local gpg cannot create post-quantum keys). Only public key material is
# ever written here: the gpg keys are generated without a passphrase and
# exported with --export, and the go-crypto entities are serialized with
# Entity.Serialize, which writes the public packets only.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MODULE="$(cd "$HERE/../.." && pwd)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf "$SCRATCH"' EXIT
export GNUPGHOME="$SCRATCH/gnupg"
mkdir -m 700 -p "$GNUPGHOME"

GPG=${GPG:-gpg}

rm -f "$HERE"/*.gpg 2>/dev/null || true

# rsa-pub.gpg: one RSA-2048 primary key that signs and encrypts, expiring in a
# year so the expiry fields are populated.
"$GPG" --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key 'rsa-fixture@example.test' rsa2048 sign,encr 1y >/dev/null 2>&1
"$GPG" --export rsa-fixture@example.test > "$HERE/rsa-pub.gpg" 2>/dev/null

# ed25519-pub.gpg: an Ed25519 primary key with a Curve25519 encryption subkey
# (the default modern gpg shape), expiring in a year.
"$GPG" --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key 'ed25519-fixture@example.test' ed25519 sign 1y >/dev/null 2>&1
FPR="$("$GPG" --batch --list-keys --with-colons ed25519-fixture@example.test |
  awk -F: '/^fpr/{print $10; exit}')"
"$GPG" --batch --pinentry-mode loopback --passphrase '' \
  --quick-add-key "$FPR" cv25519 encr 1y >/dev/null 2>&1
"$GPG" --export ed25519-fixture@example.test > "$HERE/ed25519-pub.gpg" 2>/dev/null

# The post-quantum keyrings, written by the same go-crypto version the module
# vendors. Only public packets are serialized.
cd "$MODULE"
go run testdata/openpgp/gen-pqc-keys.go "$HERE" >/dev/null

echo "openpgp fixtures written to $HERE"
ls -la "$HERE"
