# OpenPGP public-key fixtures

All files in this directory are public-key keyrings produced by `./gen.sh`
(never hand-edited). No private key material is committed: the gpg keys are
generated without a passphrase in a scratch GNUPGHOME under /tmp that is
deleted on exit and exported with `--export`, and the post-quantum entities
are serialized with go-crypto's `Entity.Serialize`, which writes the public
packets only. `gpg --list-packets *.gpg` shows no secret-key packet in any
file.

Tool versions at generation time (recorded on 2026-12-11):

- gpg (GnuPG) 2.5.24, libgcrypt 1.12.4
- ProtonMail/go-crypto v1.5.2 (the version the module vendors)

Contents:

| File | What it is | Produced by |
|---|---|---|
| rsa-pub.gpg | RSA-2048 primary key, sign+encrypt, expires one year after creation | gpg `--quick-gen-key 'rsa-fixture@example.test' rsa2048 sign,encr 1y`, then `gpg --export` |
| ed25519-pub.gpg | Ed25519 primary key with a Curve25519 encryption subkey, both expiring one year after creation | gpg `--quick-gen-key 'ed25519-fixture@example.test' ed25519 sign 1y`, `--quick-add-key <fpr> cv25519 encr 1y`, then `gpg --export` |
| mldsa65-pub.gpg | ML-DSA-65+Ed25519 primary key with an ML-KEM-768+X25519 encryption subkey (RFC 9881) | `go run testdata/openpgp/gen-pqc-keys.go <dir>`: go-crypto `NewEntity` with `Algorithm: PubKeyAlgoMldsa65Ed25519, V6Keys: true` |
| slhdsa128s-pub.gpg | SLH-DSA-SHAKE-128s primary key with an ML-KEM-768+X25519 encryption subkey (RFC 9909, RFC 9881) | same generator with `Algorithm: PubKeyAlgoSlhdsaShake128s` |

The local gpg (2.5.24) cannot create post-quantum keys: `--quick-gen-key`
with `ml-dsa65ed25519` fails with "Unknown elliptic curve". The post-quantum
fixtures come from the same go-crypto version the reader itself parses with,
so they exercise the exact packet shapes the library accepts.
