#!/usr/bin/env bash

set -e

rm -rf plugins/trivy
rm -rf plugins/trustinspector plugins/golem plugins/kosi

# rusi, cdxui, cdxrs and romi have no ppc64le build (scripts/plugin-platform-support.sh).
for plug in trivy trustinspector golem kosi
do
    mkdir -p plugins/$plug
    bash ../../scripts/stage-built-plugins.sh "../../plugins/$plug" "plugins/$plug" "ppc64"
    while IFS= read -r -d '' file; do
        if [[ "$file" != *.sha256 ]]; then
            bash ../../scripts/pack-plugin-binary.sh "$file"
            sha256sum "$file" > "${file}.sha256"
        fi
    done < <(find "plugins/$plug" -maxdepth 1 -type f -name '*ppc64*' -print0)
done
node ../../scripts/generate-metadata.js ./plugins
