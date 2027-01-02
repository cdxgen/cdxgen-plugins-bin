#!/usr/bin/env bash

set -euo pipefail

rm -rf plugins/trivy
rm -rf plugins/osquery
rm -rf plugins/dosai
rm -rf plugins/sourcekitten
rm -rf plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi
mkdir -p plugins/osquery plugins/dosai plugins/sourcekitten plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi

oras pull ghcr.io/cdxgen/cdxgen-plugins-bin:darwin-arm64 -o plugins/sourcekitten/
# oras writes the files it pulls without an execute bit, and npm packs the
# mode it finds.
chmod +x plugins/sourcekitten/sourcekitten
# build.sh stages the kosi natives into ../../plugins/kosi from
# thirdparty/kosi/build, where .github/actions/build-kosi-native puts them for
# a pull request and for a release. A missing binary fails here and in
# check-plugin-coverage.sh.
[ -f "../../plugins/kosi/kosi-darwin-arm64" ] || {
  echo "kosi-darwin-arm64 missing from plugins/kosi; the caller must stage it first" >&2
  exit 1
}

bash ../../scripts/thirdparty-downloads.sh install-osquery darwin-arm64 plugins/osquery/osqueryi-darwin-arm64.app

bash ../../scripts/thirdparty-downloads.sh install-dosai darwin-arm64 plugins/dosai/dosai-darwin-arm64
sha256sum plugins/dosai/dosai-darwin-arm64 > plugins/dosai/dosai-darwin-arm64.sha256

for plug in trivy trustinspector golem rusi kosi cdxui cdxrs romi
do
  mkdir -p "plugins/$plug"
  bash ../../scripts/stage-built-plugins.sh "../../plugins/$plug" "plugins/$plug" "darwin-arm64"
done

rm -rf private
node ../../scripts/generate-metadata.js ./plugins
