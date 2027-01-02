#!/usr/bin/env bash
set -e  # Exit on error

# Remove old plugin directories to ensure a clean build
rm -rf plugins/trivy plugins/dosai plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi
mkdir -p plugins/trivy plugins/dosai plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi

# cdxgen resolves dosai as plugins/dosai/dosai-<platform>-<arch> and reports
# linuxmusl as the platform on musl hosts, so an unsuffixed name is never found.
bash ../../scripts/thirdparty-downloads.sh install-dosai linuxmusl-amd64 plugins/dosai/dosai-linuxmusl-amd64
sha256sum plugins/dosai/dosai-linuxmusl-amd64 > plugins/dosai/dosai-linuxmusl-amd64.sha256

# trivy stages from ../../plugins/trivy like every other plugin: the trivy
# Makefile's `all` builds the linuxmusl flavours (CGO_ENABLED=0, static), so
# the package carries a real musl binary instead of the glibc linux-amd64
# artifact an older draft pulled from the ghcr image here. A missing binary
# is a loud staging failure, never a quiet swap.
# build.sh stages the kosi natives into ../../plugins/kosi from
# thirdparty/kosi/build, where .github/actions/build-kosi-native puts them for
# a pull request and for a release. A missing binary fails here and in
# check-plugin-coverage.sh.
[ -f "../../plugins/kosi/kosi-linuxmusl-amd64" ] || {
  echo "kosi-linuxmusl-amd64 missing from plugins/kosi; the caller must stage it first" >&2
  exit 1
}

for plug in trivy trustinspector golem rusi kosi cdxui cdxrs romi
do
  mkdir -p "plugins/$plug"
  bash ../../scripts/stage-built-plugins.sh "../../plugins/$plug" "plugins/$plug" "linuxmusl-amd64"
  # Compress like every other flavour's package loop; `|| true` keeps the
  # package build alive where upx declines a binary it cannot shrink.
  while IFS= read -r -d '' file; do
    if [[ "$file" != *.sha256 ]]; then
      upx -9 --lzma "$file" || true
      sha256sum "$file" > "${file}.sha256"
    fi
  done < <(find "plugins/$plug" -maxdepth 1 -type f -name '*linuxmusl-amd64*' -print0)
done
node ../../scripts/generate-metadata.js ./plugins
