#!/bin/sh
# Regenerates the post-quantum and legacy-signature fixtures (PLAN section 2.5)
# with OpenSSL 3.5 or later, which implements ML-DSA (FIPS 204), SLH-DSA
# (FIPS 205) and ML-KEM (FIPS 203). The same set backs safer-exec's
# go/internal/tlsobserve/testdata/pqc, plus the issued certificates below.
# Only certificates are written here; private keys stay in a temporary
# directory that is deleted on exit.
#
#   mldsa65-root.pem     ML-DSA-65 root CA, self-signed
#   mldsa44-int.pem      ML-DSA-44 intermediate CA, signed by the root
#   ecdsa-leaf.pem       ECDSA P-256 server certificate, signed by the intermediate
#   mlkem768-leaf.pem    ML-KEM-768 key certificate, signed by the intermediate
#   slhdsa-root.pem      SLH-DSA-SHA2-128s root CA, self-signed
#   slhdsa-int.pem       ECDSA P-256 intermediate CA, signed by the SLH-DSA root
#   sha1-root.pem        RSA-2048 root CA, self-signed with SHA-1
#   sha1-int.pem         RSA-2048 intermediate CA, signed by the SHA-1 root with SHA-1
# and, when a JDK and the Bouncy Castle jars are available, the stateful
# and GM/T set (see the bottom of the file): hss-lms, xmss, xmssmt,
# HashSLH-DSA, sm2, sm3rsa and the ecdsa-p384 control pair.
set -eu
out=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
openssl version

printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > ca.ext
printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:pq.observe.test\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > leaf.ext
root() { # key algorithm, subject, output, keygen option, extra req options
  openssl genpkey -algorithm "$1" -out "$3.key" ${4:+-pkeyopt "$4"}
  openssl req -x509 -new -key "$3.key" -subj "/CN=$2" -days 3650 ${5:-} \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$out/$3.pem"
}
issue() { # key algorithm, subject, output, issuer, extensions, keygen option, extra x509 options
  openssl genpkey -algorithm "$1" -out "$3.key" ${6:+-pkeyopt "$6"}
  openssl req -new -key "$3.key" -subj "/CN=$2" -out "$3.csr"
  openssl x509 -req -in "$3.csr" -CA "$out/$4.pem" -CAkey "$4.key" -set_serial 0x$(openssl rand -hex 8) \
    -days 825 -extfile "$5" ${7:-} -out "$out/$3.pem"
}

root ML-DSA-65 "PQ Test Root ML-DSA-65" mldsa65-root
issue ML-DSA-44 "PQ Test Issuing ML-DSA-44" mldsa44-int mldsa65-root ca.ext
issue EC "pq.observe.test" ecdsa-leaf mldsa44-int leaf.ext ec_paramgen_curve:P-256
openssl genpkey -algorithm ML-KEM-768 -out kem.key
openssl pkey -in kem.key -pubout -out kem.pub
openssl x509 -new -force_pubkey kem.pub -subj "/CN=kem.observe.test" -CA "$out/mldsa44-int.pem" -CAkey mldsa44-int.key \
  -set_serial 0x$(openssl rand -hex 8) -days 825 -extfile leaf.ext -out "$out/mlkem768-leaf.pem"
root SLH-DSA-SHA2-128s "PQ Test Root SLH-DSA-SHA2-128s" slhdsa-root
issue EC "PQ Test Issuing under SLH-DSA" slhdsa-int slhdsa-root ca.ext ec_paramgen_curve:P-256
root RSA "Legacy Test Root SHA-1" sha1-root rsa_keygen_bits:2048 -sha1
issue RSA "Legacy Test Issuing SHA-1" sha1-int sha1-root ca.ext rsa_keygen_bits:2048 -sha1

# The stateful hash-based, HashSLH-DSA and GM/T certificates
# (hss-lms, xmss, xmssmt, HashSLH-DSA, sm2, sm3rsa and the
# ecdsa-p384 control pair). No OpenSSL release issues these, so they come
# from GenStatefulPqCerts.java with Bouncy Castle jdk18on; the jars of
# BC_VERSION (default 1.85) are read from the local Maven repository, or from
# $BC_CP when set. The
# generator writes a certificate only after its signature verified with
# the issuer public key parsed back from the SubjectPublicKeyInfo it
# carries, and keeps the private keys in memory only.
BC_VERSION=${BC_VERSION:-1.85}
if [ -z "${BC_CP:-}" ]; then
  # One version for all three jars. The newest entry of an artifact directory
  # can be a resolver file, or a bcprov with no bcpkix of the same release.
  bc_jar() {
    printf '%s\n' "$HOME/.m2/repository/org/bouncycastle/$1-jdk18on/$BC_VERSION/$1-jdk18on-$BC_VERSION.jar"
  }
  BC_CP="$(bc_jar bcprov):$(bc_jar bcpkix):$(bc_jar bcutil)"
fi
bc_jars_readable() {
  local IFS=: jar
  for jar in $BC_CP; do [ -r "$jar" ] || return 1; done
  return 0
}
if command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1 && bc_jars_readable; then
  mkdir -p "$tmp/classes"
  javac -cp "$BC_CP" -d "$tmp/classes" "$out/GenStatefulPqCerts.java"
  java -cp "$BC_CP:$tmp/classes" GenStatefulPqCerts "$out"
else
  echo "javac or the Bouncy Castle $BC_VERSION jars not found: keeping the committed stateful certificates" >&2
fi
