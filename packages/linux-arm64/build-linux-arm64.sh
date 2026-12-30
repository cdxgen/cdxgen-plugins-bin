#!/usr/bin/env bash

set -euo pipefail

rm -rf plugins/trivy
rm -rf plugins/osquery
rm -rf plugins/dosai
# No sourcekitten on Linux: SourceKitten links the Swift runtime of the
# toolchain that built it, and Linux Swift has no stable ABI, so a prebuilt
# binary only runs next to that exact toolchain (cdxgen-plugins-bin#119).
# cdxgen's container images build it against their own Swift instead.
rm -rf plugins/sourcekitten
rm -rf plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi
mkdir -p plugins/osquery plugins/dosai plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi

# kosi natives are staged into ../../plugins/kosi by build.sh, from
# thirdparty/kosi/build - built there (test.yml's kosi_*_prebuild jobs) or
# pulled from the ghcr cache (release.yml). This script no longer races a
# concurrent native-builds run for a cache tag; a missing binary is a loud
# failure here and in check-plugin-coverage.sh, never a quiet omission.
[ -f "../../plugins/kosi/kosi-linux-arm64" ] || {
  echo "kosi-linux-arm64 missing from plugins/kosi; the caller must stage it first" >&2
  exit 1
}

bash ../../scripts/thirdparty-downloads.sh install-osquery linux-arm64 plugins/osquery/osqueryi-linux-arm64
upx -9 --lzma plugins/osquery/osqueryi-linux-arm64
sha256sum plugins/osquery/osqueryi-linux-arm64 > plugins/osquery/osqueryi-linux-arm64.sha256

bash ../../scripts/thirdparty-downloads.sh install-dosai linux-arm64 plugins/dosai/dosai-linux-arm64
sha256sum plugins/dosai/dosai-linux-arm64 > plugins/dosai/dosai-linux-arm64.sha256

for plug in trivy trustinspector golem rusi kosi cdxui cdxrs romi
do
    mkdir -p "plugins/$plug"
    bash ../../scripts/stage-built-plugins.sh "../../plugins/$plug" "plugins/$plug" "linux-arm64"
    while IFS= read -r -d '' file; do
        if [[ "$file" != *.sha256 ]]; then
            bash ../../scripts/pack-plugin-binary.sh "$file"
            sha256sum "$file" > "${file}.sha256"
        fi
    done < <(find "plugins/$plug" -maxdepth 1 -type f -name '*linux-arm64*' -print0)
done
node ../../scripts/generate-metadata.js ./plugins
